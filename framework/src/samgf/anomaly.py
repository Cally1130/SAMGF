"""Deliverable A3: Access Anomaly Rules Pack.

Deterministic, explainable rules evaluated over Deliverable A2 audit events and
the current role memberships. Every finding is a *proposal for human review*;
nothing here changes access automatically.

Rules
-----
A3-01 OVER_PERMISSIONED     a role grants permissions that went unused in the review window
A3-02 DORMANT_ACCOUNT       an active account with memberships has no activity in the window
A3-03 FAILED_AUTH_BURST     repeated failed sign-ins by one actor within a short interval
A3-04 CROSS_SCOPE_PROBING   denials across several departments by one actor within a day
A3-05 UNUSUAL_VOLUME        an actor's daily volume far above the baseline of its role
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from statistics import mean, pstdev


@dataclass
class RulesConfig:
    review_window_days: int = 90
    dormant_days: int = 60
    failed_auth_threshold: int = 5
    failed_auth_minutes: int = 15
    probing_departments: int = 3
    volume_sigma: float = 3.0
    volume_floor: int = 20


@dataclass
class Finding:
    rule_id: str
    rule: str
    severity: str
    subject: str
    evidence: dict = field(default_factory=dict)
    human_review: bool = True

    def as_dict(self):
        return {"rule_id": self.rule_id, "rule": self.rule, "severity": self.severity,
                "subject": self.subject, "evidence": self.evidence, "human_review": self.human_review}


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def run_rules(events: list, memberships: list, model, as_of: datetime, config: RulesConfig | None = None) -> list:
    """events: rows from AuditTrail.list_events(); memberships: dicts with person_key, organization,
    department, role, enabled, active. Returns a list of Finding."""
    cfg = config or RulesConfig()
    findings = []
    window_start = as_of - timedelta(days=cfg.review_window_days)
    recent = [e for e in events if window_start <= _ts(e["occurred_at"]) <= as_of]

    # --- A3-01 over-permissioning: granted vs used ---
    used = defaultdict(set)
    for e in recent:
        if e["outcome"] == "allow":
            used[(e["actor"], e["organization"], e["department"])].add(e["action"])
    held = defaultdict(list)
    for m in memberships:
        if m["enabled"] and m["active"]:
            held[(m["person_key"], m["organization"], m["department"])].append(m["role"])
    active_actors = {e["actor"] for e in recent}
    for (person, org, dept), roles in sorted(held.items()):
        if person not in active_actors:
            continue  # no activity at all: reported once, as DORMANT_ACCOUNT (A3-02)
        for role in sorted(roles):
            others = set().union(*[model.role_permissions(r) for r in roles if r != role]) if len(roles) > 1 else set()
            unique = model.role_permissions(role) - others
            unused = unique - used[(person, org, dept)]
            if unique and unused:
                findings.append(Finding("A3-01", "OVER_PERMISSIONED", "medium", person,
                                        {"organization": org, "department": dept, "role": role,
                                         "unused_permissions": sorted(unused),
                                         "used_permissions": sorted(unique - unused),
                                         "window_days": cfg.review_window_days}))

    # --- A3-02 dormant accounts ---
    last_seen = {}
    for e in events:
        t = _ts(e["occurred_at"])
        if t <= as_of and (e["actor"] not in last_seen or t > last_seen[e["actor"]]):
            last_seen[e["actor"]] = t
    for person in sorted({p for (p, _, _) in held}):
        seen = last_seen.get(person)
        if seen is None or (as_of - seen).days >= cfg.dormant_days:
            findings.append(Finding("A3-02", "DORMANT_ACCOUNT", "medium", person,
                                    {"last_activity": seen.isoformat() if seen else None,
                                     "threshold_days": cfg.dormant_days}))

    # --- A3-03 failed authentication bursts ---
    fails = defaultdict(list)
    for e in recent:
        if e["action"] == "auth:login" and e["outcome"] == "deny":
            fails[e["actor"]].append(_ts(e["occurred_at"]))
    span = timedelta(minutes=cfg.failed_auth_minutes)
    for actor, times in sorted(fails.items()):
        times.sort()
        for i in range(len(times)):
            j = i
            while j + 1 < len(times) and times[j + 1] - times[i] <= span:
                j += 1
            if j - i + 1 >= cfg.failed_auth_threshold:
                findings.append(Finding("A3-03", "FAILED_AUTH_BURST", "high", actor,
                                        {"failures": j - i + 1, "first": times[i].isoformat(),
                                         "within_minutes": cfg.failed_auth_minutes}))
                break

    # --- A3-04 cross-scope probing ---
    scope_denials = defaultdict(lambda: defaultdict(set))
    for e in recent:
        if e["outcome"] == "deny" and e["reason"] in ("department_scope_mismatch", "no_active_department_membership"):
            scope_denials[e["actor"]][_ts(e["occurred_at"]).date()].add(e["department"])
    for actor, days in sorted(scope_denials.items()):
        for day, depts in sorted(days.items()):
            if len(depts) >= cfg.probing_departments:
                findings.append(Finding("A3-04", "CROSS_SCOPE_PROBING", "high", actor,
                                        {"date": day.isoformat(), "departments": sorted(depts)}))
                break

    # --- A3-05 unusual volume against the role baseline ---
    primary_role = {}
    for (person, _, _), roles in held.items():
        primary_role.setdefault(person, sorted(roles)[0])
    daily = defaultdict(int)
    for e in recent:
        if e["outcome"] == "allow" and e["actor"] in primary_role:
            daily[(e["actor"], _ts(e["occurred_at"]).date())] += 1
    by_role = defaultdict(list)
    for (actor, _), n in daily.items():
        by_role[primary_role[actor]].append(n)
    flagged = set()
    for (actor, day), n in sorted(daily.items()):
        sample = by_role[primary_role[actor]]
        if len(sample) < 5 or actor in flagged:
            continue
        threshold = max(cfg.volume_floor, mean(sample) + cfg.volume_sigma * pstdev(sample))
        if n > threshold:
            flagged.add(actor)
            findings.append(Finding("A3-05", "UNUSUAL_VOLUME", "high", actor,
                                    {"date": day.isoformat(), "count": n, "role": primary_role[actor],
                                     "threshold": round(threshold, 1)}))
    return findings


def memberships_from_db(db) -> list:
    rows = db.connection.execute("""SELECT m.person_key, m.organization, m.department, m.role, m.enabled,
        COALESCE(p.active, 0) AS active FROM memberships m LEFT JOIN people p USING(person_key)""").fetchall()
    return [dict(r) for r in rows]


def evaluate(findings: list, labels: set) -> dict:
    """Compare findings with ground-truth labels {(rule_id, subject)}: precision and recall per rule."""
    got = {(f.rule_id, f.subject) for f in findings}
    rules = sorted({r for r, _ in labels} | {r for r, _ in got})
    out = {}
    for rule in rules:
        g = {x for x in got if x[0] == rule}
        t = {x for x in labels if x[0] == rule}
        tp = len(g & t)
        out[rule] = {"true_positives": tp, "false_positives": len(g - t), "false_negatives": len(t - g),
                     "precision": tp / len(g) if g else 1.0, "recall": tp / len(t) if t else 1.0}
    return out
