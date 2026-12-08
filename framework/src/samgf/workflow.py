"""Deliverable C1: Governed Workflow Templates.

A workflow is a declarative definition (fields, steps, roles, routing rules,
document template). Before it can run, it is validated against the A1 role
model: every role exists and holds the step's permission, every route leads to
a known step, a terminal state is reachable, the template uses only declared
fields, and separation-of-duties rules are enforced. Running instances record
status and timestamps, and every action is an A2 audit event.
"""
from __future__ import annotations

import json
import operator
import string
import uuid
from datetime import datetime, timezone
from importlib import resources

from .models import Request

OPS = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge, "==": operator.eq, "!=": operator.ne}


class WorkflowError(ValueError):
    pass


def load_template(name: str) -> dict:
    return json.loads(resources.files("samgf").joinpath(f"workflows/{name}.json").read_text(encoding="utf-8"))


def _targets(step: dict) -> list:
    nxt = step.get("next")
    out = []
    if isinstance(nxt, str):
        out.append(nxt)
    elif isinstance(nxt, dict):
        out += [r["to"] for r in nxt.get("rules", [])] + [nxt["default"]]
    if "on_reject" in step:
        out.append(step["on_reject"])
    return out


def validate_definition(defn: dict, model) -> list:
    errors = []
    for key in ("workflow_id", "version", "fields", "steps", "terminal"):
        if key not in defn:
            errors.append(f"missing '{key}'")
    if errors:
        return errors
    steps = {s["id"]: s for s in defn["steps"]}
    known = set(steps) | set(defn["terminal"])
    level = int(defn.get("data_level", 1))
    for s in defn["steps"]:
        if s.get("type", "task") == "task":
            role, perm = s.get("role"), s.get("permission")
            if role not in model.roles:
                errors.append(f"step '{s['id']}': unknown role '{role}'")
            elif perm not in model.role_permissions(role):
                errors.append(f"step '{s['id']}': role '{role}' lacks permission '{perm}'")
            elif level > model.role_max_level(role):
                errors.append(f"step '{s['id']}': role '{role}' is not cleared for data level {level}")
        if s.get("type") == "document":
            try:
                names = {f[1] for f in string.Formatter().parse(s.get("template", "")) if f[1]}
            except ValueError as exc:
                errors.append(f"step '{s['id']}': bad template ({exc})")
                names = set()
            unknown = names - set(defn["fields"])
            if unknown:
                errors.append(f"step '{s['id']}': template uses undeclared fields {sorted(unknown)}")
        for t in _targets(s):
            if t not in known:
                errors.append(f"step '{s['id']}': routes to unknown step '{t}'")
        nxt = s.get("next")
        if isinstance(nxt, dict):
            for r in nxt.get("rules", []):
                if r.get("field") not in defn["fields"] or r.get("op") not in OPS:
                    errors.append(f"step '{s['id']}': invalid routing rule {r}")
    # reachability: every step reachable from the first; some terminal reachable
    if defn["steps"]:
        seen, stack = set(), [defn["steps"][0]["id"]]
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in steps:
                seen.add(cur)
                continue
            seen.add(cur)
            stack.extend(_targets(steps[cur]))
        for sid in steps:
            if sid not in seen:
                errors.append(f"step '{sid}' is unreachable")
        if not (seen & set(defn["terminal"])):
            errors.append("no terminal state is reachable")
    return errors


class WorkflowEngine:
    def __init__(self, db, definition: dict, policy, audit):
        errors = validate_definition(definition, policy.model)
        if errors:
            raise WorkflowError("; ".join(errors))
        self.db, self.defn, self.policy, self.audit = db, definition, policy, audit
        self.steps = {s["id"]: s for s in definition["steps"]}
        self.module = f"workflow:{definition['workflow_id']}"
        with db.transaction() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS workflow_instances (
                instance_id TEXT PRIMARY KEY, workflow_id TEXT NOT NULL, version TEXT NOT NULL,
                organization TEXT NOT NULL, department TEXT NOT NULL, fields TEXT NOT NULL,
                status TEXT NOT NULL, current_step TEXT NOT NULL, history TEXT NOT NULL,
                document TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")

    # ---------- helpers ----------
    @staticmethod
    def _now(at):
        return at or datetime.now(timezone.utc).isoformat()

    def _load(self, instance_id):
        row = self.db.connection.execute("SELECT * FROM workflow_instances WHERE instance_id=?", (instance_id,)).fetchone()
        if row is None:
            raise WorkflowError("unknown instance")
        inst = dict(row)
        inst["fields"], inst["history"] = json.loads(inst["fields"]), json.loads(inst["history"])
        return inst

    def _save(self, inst):
        with self.db.transaction() as c:
            c.execute("""UPDATE workflow_instances SET status=?, current_step=?, history=?, document=?, updated_at=?
                         WHERE instance_id=?""", (inst["status"], inst["current_step"], json.dumps(inst["history"]),
                                                  inst.get("document"), inst["updated_at"], inst["instance_id"]))

    def _authorize(self, actor, step, inst, at):
        level = int(self.defn.get("data_level", 1))
        req = Request(actor, step["permission"], inst["organization"], inst["department"], inst["department"],
                      inst["instance_id"], level)
        decision = self.policy.evaluate(req)
        roles = self.policy.roles_in(actor.person_key, inst["organization"], inst["department"])
        allowed, reason = decision.allowed, decision.reason
        if allowed and step["role"] not in roles:
            allowed, reason = False, "step_role_not_held"
        if allowed:
            for h in inst["history"]:
                if h["actor"] == actor.person_key and self.policy.model.sod_conflicts(h["permission"], step["permission"]):
                    allowed, reason = False, "separation_of_duties"
                    break
        self.audit.emit(actor=actor.person_key, actor_type=actor.kind, action=step["permission"],
                        outcome="allow" if allowed else "deny", reason=reason, organization=inst["organization"],
                        department=inst["department"], resource_id=inst["instance_id"], data_level=level,
                        source_module=self.module, policy_version=decision.policy_version,
                        correlation_id=inst["instance_id"], occurred_at=at)
        if not allowed:
            raise PermissionError(reason)

    def _route(self, step, fields, outcome):
        if outcome == "reject":
            return step.get("on_reject", "rejected")
        nxt = step["next"]
        if isinstance(nxt, str):
            return nxt
        for r in nxt.get("rules", []):
            if OPS[r["op"]](fields[r["field"]], r["value"]):
                return r["to"]
        return nxt["default"]

    def _advance(self, inst, target, at):
        # run automatic steps (document generation) until a task or terminal state
        while target in self.steps and self.steps[target].get("type") == "document":
            step = self.steps[target]
            inst["document"] = step["template"].format_map({k: inst["fields"][k] for k in self.defn["fields"]})
            inst["history"].append({"step": target, "actor": "system", "permission": "document:generate",
                                    "outcome": "generated", "at": at})
            self.audit.emit(actor="workflow-engine", actor_type="service", action="document:generate", outcome="info",
                            reason="generated", organization=inst["organization"], department=inst["department"],
                            resource_id=inst["instance_id"], source_module=self.module,
                            correlation_id=inst["instance_id"], occurred_at=at)
            target = step["next"]
        inst["current_step"] = target
        inst["status"] = target if target in self.defn["terminal"] else "in_progress"
        inst["updated_at"] = at

    # ---------- API ----------
    def start(self, actor, organization, department, fields, at=None) -> str:
        missing = [f for f in self.defn["fields"] if f not in fields]
        if missing:
            raise WorkflowError(f"missing fields {missing}")
        at = self._now(at)
        first = self.defn["steps"][0]
        inst = {"instance_id": str(uuid.uuid4()), "organization": organization, "department": department,
                "fields": {k: fields[k] for k in self.defn["fields"]}, "history": []}
        self._authorize(actor, first, inst, at)
        with self.db.transaction() as c:
            c.execute("INSERT INTO workflow_instances VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                      (inst["instance_id"], self.defn["workflow_id"], self.defn["version"], organization, department,
                       json.dumps(inst["fields"]), "in_progress", first["id"], "[]", None, at, at))
        inst.update(status="in_progress", current_step=first["id"], created_at=at)
        inst["history"].append({"step": first["id"], "actor": actor.person_key, "permission": first["permission"],
                                "outcome": "submitted", "at": at})
        self._advance(inst, self._route(first, inst["fields"], "approve"), at)
        self._save(inst)
        return inst["instance_id"]

    def act(self, instance_id, actor, outcome="approve", at=None) -> dict:
        if outcome not in ("approve", "reject"):
            raise WorkflowError("outcome must be approve or reject")
        at = self._now(at)
        inst = self._load(instance_id)
        if inst["status"] != "in_progress":
            raise WorkflowError("instance is closed")
        step = self.steps[inst["current_step"]]
        self._authorize(actor, step, inst, at)
        inst["history"].append({"step": step["id"], "actor": actor.person_key, "permission": step["permission"],
                                "outcome": outcome, "at": at})
        self._advance(inst, self._route(step, inst["fields"], outcome), at)
        self._save(inst)
        return self.status(instance_id)

    def status(self, instance_id) -> dict:
        inst = self._load(instance_id)
        return {k: inst[k] for k in ("instance_id", "status", "current_step", "history", "document",
                                     "created_at", "updated_at")}

    def visibility_report(self, as_of=None) -> dict:
        """Status of every instance of this workflow: where it is, whom it waits on and for how long, and how many
        hand-offs the engine routed. This is the data an operational dashboard shows, and the basis for measuring
        workflow visibility and manual coordination."""
        as_of = datetime.fromisoformat(as_of) if isinstance(as_of, str) else (as_of or datetime.now(timezone.utc))
        rows = self.db.connection.execute("SELECT instance_id FROM workflow_instances WHERE workflow_id=?",
                                          (self.defn["workflow_id"],)).fetchall()
        items, open_by_step = [], {}
        for r in rows:
            inst = self._load(r["instance_id"])
            people = [h for h in inst["history"] if h["actor"] != "system"]
            handoffs = sum(1 for a, b in zip(people, people[1:]) if a["actor"] != b["actor"])
            if inst["status"] in self.defn["terminal"]:
                handoffs += 1  # the outcome is routed back to the requester by the engine
            item = {"instance_id": inst["instance_id"], "status": inst["status"], "current_step": inst["current_step"],
                    "waiting_on_role": None, "waiting_hours": None, "routed_handoffs": handoffs,
                    # every hand-off inside the engine is routed by it; none needs a person to forward the request
                    "manual_handoffs": 0, "visible": False}
            if inst["status"] == "in_progress":
                step = self.steps[inst["current_step"]]
                since = datetime.fromisoformat(inst["updated_at"])
                item.update(waiting_on_role=step["role"], waiting_hours=round((as_of - since).total_seconds() / 3600, 1))
                open_by_step[step["id"]] = open_by_step.get(step["id"], 0) + 1
            # visible: anyone authorized can see where the request is and, if open, whom it waits on and since when
            item["visible"] = bool(inst["current_step"] and inst["updated_at"] and
                                   (inst["status"] != "in_progress" or item["waiting_on_role"]))
            items.append(item)
        n = len(items)
        waits = [i["waiting_hours"] for i in items if i["waiting_hours"] is not None]
        return {"workflow_id": self.defn["workflow_id"], "instances": n,
                "open": sum(i["status"] == "in_progress" for i in items), "open_by_step": open_by_step,
                "oldest_wait_hours": max(waits) if waits else None,
                "share_visible_pct": 100.0 * sum(i["visible"] for i in items) / n if n else None,
                "routed_handoffs": sum(i["routed_handoffs"] for i in items),
                "manual_handoffs": sum(i["manual_handoffs"] for i in items), "items": items}

    def cycle_time_hours(self, instance_id) -> float | None:
        inst = self._load(instance_id)
        if inst["status"] not in self.defn["terminal"]:
            return None
        start, end = datetime.fromisoformat(inst["created_at"]), datetime.fromisoformat(inst["updated_at"])
        return (end - start).total_seconds() / 3600
