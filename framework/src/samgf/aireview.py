"""Deliverable B3 (tooling): the governed path for AI-assisted code review.

Every AI review request goes through one function, ``GovernedAIReview.review``, which
applies the controls of docs/B3_GOVERNED_AI_DEVELOPMENT.md in order:

1. Identity and scope (A1): the AI agent acts only on behalf of a verified, active
   developer with a role in the repository's department, and never beyond what both
   the agent and that developer may do.
2. Model approval (B3): the model must be registered and approved for the repository's
   data level.
3. Screening (B3): protected identifiers and secrets are redacted before any code leaves.
4. Audit (A2): the request is written as an audit event, allowed or refused, naming the
   agent, the developer, the model, the data level and the number of redactions. The
   code and the model's output are not written to the audit trail.
5. Advisory output (B3): suggestions are marked advisory; nothing is applied automatically.
6. Release (B1): ``ai_usage_for_change`` reads AI use for a change back from the audit
   trail, and ``release.evaluate_release(..., ai_usage=...)`` then requires an independent
   human review, so AI use does not depend on the author declaring it.

Refactoring (``propose_refactor`` and ``decide``): the same gates apply (permission
``code:ai_refactor``). The model proposes changed files from redacted code; the proposal is
checked (only requested files, no invented placeholders, no new protected data or secrets),
audited, and held. It is applied only after a person with the developer role accepts it, and
``decide`` returns the accepted text: the framework never writes code itself. Redacted values
are restored only in the accepted text, so they never reach the model.

Measurement: ``refactoring_metrics`` reports governance coverage (share of AI-assisted changes that went
through this path and were decided by a person), accepted, rejected and refused proposals, and the security
findings before and after accepted proposals.

Connectors: ``OfflineRuleReviewer`` (deterministic, no AI service; used in tests) and
``LocalHTTPModel`` (optional; a locally hosted model over HTTP, loopback only unless
explicitly allowed). No model, AI service or network call is used unless configured.
"""
from __future__ import annotations

import difflib
import json
import re
import urllib.request
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlparse

from .aigov import ModelRegistry, redact, screen
from .analysis import review_source
from .audit import AuditTrail
from .models import Principal, Request
from .policy import PolicyEngine

ACTION = "code:ai_review"
REFACTOR_ACTION = "code:ai_refactor"
AI_ACTIONS = (ACTION, REFACTOR_ACTION)
SOURCE_MODULE = "ai-review"
_TOKEN = re.compile(r"\[REDACTED:[a-z_]+:\d+\]")
DEFAULT_AGENT = "code-review-assistant"


class ModelConnector(Protocol):
    """A model the gateway may call. It receives only redacted code."""
    name: str

    def review(self, files: dict) -> list:
        """files: {path: redacted text}. Returns [{"file", "message", "severity"}]."""

    # Optional, for refactoring:
    # def refactor(self, files: dict, instruction: str) -> dict:
    #     """files: {path: redacted text}. Returns {path: proposed full text} for changed files only.
    #     Placeholders such as [REDACTED:email:1] must be kept unchanged or removed, never invented."""


class OfflineRuleReviewer:
    """Deterministic reviewer built on the analysis rule. Contains no AI; for tests and offline use."""
    name = "offline-rule-reviewer"

    def review(self, files: dict) -> list:
        out = []
        for path, text in files.items():
            for f in review_source(text):
                out.append({"file": path, "message": f["message"], "severity": f["severity"], "rule": f["rule"]})
        return out

    def refactor(self, files: dict, instruction: str = "") -> dict:
        """Deterministic fix for the one rule it knows: add a department-scoped authorization check after an
        authentication check that has none. Stands in for a model in tests and offline use."""
        out = {}
        for path, text in files.items():
            if not review_source(text):
                continue
            lines, new = text.split("\n"), []
            for line in lines:
                new.append(line)
                m = re.search(r"([A-Za-z_][\w.]*)\.is_authenticated", line)
                if m and line.rstrip().endswith(":"):
                    indent = line[:len(line) - len(line.lstrip())] + "    "
                    new.append(f"{indent}require_department_role({m.group(1)})  "
                               "# proposed: check the department of the stored record")
            out[path] = "\n".join(new)
        return out


class LocalHTTPModel:
    """A locally hosted model reached over HTTP (request/response shape of common local model servers:
    POST {"model", "prompt", "stream": false} -> {"response": "..."}). Adapt ``_payload`` / ``_parse``
    to your server. Refuses non-loopback endpoints unless ``allow_remote=True`` (B3 rule 2)."""

    PROMPT = ("You are an advisory code reviewer. Point out missing authorization checks, missing audit "
              "logging and unsafe handling of protected data. Your comments are advisory; a human decides.\n\n")

    def __init__(self, name: str, endpoint: str, model: str, timeout: float = 30.0, allow_remote: bool = False):
        host = urlparse(endpoint).hostname or ""
        if not allow_remote and host not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("LocalHTTPModel endpoint must be loopback unless allow_remote=True")
        self.name, self.endpoint, self.model, self.timeout = name, endpoint, model, timeout

    def _payload(self, files: dict) -> dict:
        body = "\n\n".join(f"--- {p}\n{t}" for p, t in files.items())
        return {"model": self.model, "prompt": self.PROMPT + body, "stream": False}

    def _parse(self, data: dict) -> list:
        text = str(data.get("response", "")).strip()
        return [{"file": "*", "message": text, "severity": "review"}] if text else []

    def _post(self, payload: dict) -> dict:
        req = urllib.request.Request(self.endpoint, data=json.dumps(payload).encode("utf-8"),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 (endpoint checked above)
            return json.loads(resp.read().decode("utf-8"))

    def review(self, files: dict) -> list:
        return self._parse(self._post(self._payload(files)))

    REFACTOR_PROMPT = ("Revise this file as instructed. Keep every placeholder such as [REDACTED:email:1] exactly as "
                       "it is, or remove it; never invent one. Return the complete revised file in a single fenced "
                       "code block and nothing else.\n\nInstruction: {instruction}\n\n--- {path}\n{text}")

    def refactor(self, files: dict, instruction: str = "") -> dict:
        out = {}
        for path, text in files.items():
            prompt = self.REFACTOR_PROMPT.format(instruction=instruction or "improve security", path=path, text=text)
            reply = str(self._post({"model": self.model, "prompt": prompt, "stream": False}).get("response", ""))
            m = re.search(r"```[a-zA-Z0-9_+-]*\n(.*?)```", reply, re.S)
            if m and m.group(1).rstrip("\n") != text.rstrip("\n"):
                out[path] = m.group(1).rstrip("\n") + ("\n" if text.endswith("\n") else "")
        return out


def redact_numbered(text: str) -> tuple:
    """Redact like ``aigov.redact`` but with numbered placeholders ([REDACTED:email:1]) so accepted changes can be
    restored. Returns (redacted text, {placeholder: original value}, Counter of types)."""
    out, pos, mapping, counts = [], 0, {}, Counter()
    for f in screen(text):
        counts[f["type"]] += 1
        token = f"[REDACTED:{f['type']}:{counts[f['type']]}]"
        mapping[token] = text[f["start"]:f["end"]]
        out += [text[pos:f["start"]], token]
        pos = f["end"]
    out.append(text[pos:])
    return "".join(out), mapping, counts


def _diff_stats(before: str, after: str) -> tuple:
    diff = list(difflib.unified_diff(before.splitlines(), after.splitlines(), lineterm=""))
    added = sum(1 for d in diff if d.startswith("+") and not d.startswith("+++"))
    removed = sum(1 for d in diff if d.startswith("-") and not d.startswith("---"))
    return added, removed


@dataclass
class ReviewRequest:
    change_id: str                  # change ticket, e.g. CHG-3107; links the review to the release
    organization: str
    department: str                 # department that owns the repository
    data_level: int                 # protection level of the repository's code (1..4)
    files: dict = field(default_factory=dict)   # {path: text}
    model_name: str = OfflineRuleReviewer.name


@dataclass
class RefactorRequest(ReviewRequest):
    instruction: str = "Add missing authorization checks and keep protected data out of source code."


class GovernedAIReview:
    def __init__(self, policy: PolicyEngine, audit: AuditTrail, registry: ModelRegistry, connectors,
                 agent: str = DEFAULT_AGENT):
        self.policy, self.audit, self.registry, self.agent = policy, audit, registry, agent
        self.connectors = {c.name: c for c in connectors}
        self.proposals = {}   # held proposals; the audit trail is the durable record

    def _event(self, developer: str, req: ReviewRequest, outcome: str, reason: str, action: str = ACTION,
               resource_id: str = ""):
        return self.audit.emit(actor=self.agent, actor_type="ai_agent", on_behalf_of=developer, action=action,
                               outcome=outcome, reason=reason, organization=req.organization,
                               department=req.department, resource_id=resource_id or req.change_id,
                               data_level=req.data_level,
                               source_module=SOURCE_MODULE, policy_version=self.policy.VERSION,
                               correlation_id=req.change_id)

    def _refuse(self, developer: str, req: ReviewRequest, reason: str, action: str = ACTION) -> dict:
        event = self._event(developer, req, "deny", reason, action)
        return {"status": "refused", "reason": reason, "suggestions": [], "usage": None, "event_id": event["event_id"]}

    def _gate(self, developer: Principal, req: ReviewRequest, action: str):
        """Steps 1-2 for any AI request. Returns (connector, None) or (None, refusal)."""
        who = developer.person_key
        if developer.kind != "person":
            return None, self._refuse(who, req, "requester_must_be_a_person", action)
        agent = Principal(self.agent, True, kind="ai_agent", on_behalf_of=who if developer.active else "")
        decision = self.policy.evaluate(Request(agent, action, req.organization, req.department, req.department,
                                                req.change_id, req.data_level))
        if not decision.allowed:
            return None, self._refuse(who, req, decision.reason, action)
        auth = self.registry.authorize(req.model_name, req.data_level)
        if not auth["allowed"]:
            return None, self._refuse(who, req, auth["reason"], action)
        connector = self.connectors.get(req.model_name)
        if connector is None:
            return None, self._refuse(who, req, "no_connector_for_model", action)
        return connector, None

    def review(self, developer: Principal, req: ReviewRequest) -> dict:
        who = developer.person_key
        connector, refusal = self._gate(developer, req, ACTION)
        if refusal:
            return refusal

        redacted, counts = {}, Counter()
        for path, text in req.files.items():
            clean, findings = redact(text)
            redacted[path] = clean
            counts.update(f["type"] for f in findings)
        try:
            suggestions = connector.review(redacted)
        except Exception as exc:  # the model failed; record it, apply nothing
            event = self._event(who, req, "error", f"model_call_failed:{type(exc).__name__}")
            return {"status": "error", "reason": "model_call_failed", "suggestions": [], "usage": None,
                    "event_id": event["event_id"]}

        model = self.registry.models[req.model_name]
        reason = f"model={model.name}; hosting={model.hosting}; redactions={sum(counts.values())}"
        event = self._event(who, req, "allow", reason)
        usage = {"change_id": req.change_id, "agent": self.agent, "on_behalf_of": who, "model": model.name,
                 "hosting": model.hosting, "data_level": req.data_level, "files": sorted(req.files),
                 "redactions": dict(sorted(counts.items())), "suggestions": len(suggestions), "advisory": True,
                 "event_id": event["event_id"], "event_hash": event["hash"], "occurred_at": event["occurred_at"]}
        return {"status": "completed", "reason": "advisory_review_completed", "usage": usage,
                "suggestions": [dict(s, advisory=True) for s in suggestions], "sent": redacted,
                "event_id": event["event_id"]}

    # ---------- refactoring: the model proposes, a person decides ----------
    def propose_refactor(self, developer: Principal, req: RefactorRequest) -> dict:
        who = developer.person_key
        connector, refusal = self._gate(developer, req, REFACTOR_ACTION)
        if refusal:
            return refusal
        if not hasattr(connector, "refactor"):
            return self._refuse(who, req, "connector_cannot_refactor", REFACTOR_ACTION)

        redacted, mappings, counts = {}, {}, Counter()
        for path, text in req.files.items():
            redacted[path], mappings[path], c = redact_numbered(text)
            counts.update(c)
        try:
            proposed = connector.refactor(redacted, req.instruction)
        except Exception as exc:
            event = self._event(who, req, "error", f"model_call_failed:{type(exc).__name__}", REFACTOR_ACTION)
            return {"status": "error", "reason": "model_call_failed", "proposal": None, "event_id": event["event_id"]}

        # Check the proposal before any person sees it as applicable.
        problem = None
        if set(proposed) - set(req.files):
            problem = "proposal_outside_requested_files"
        for path, text in proposed.items():
            if problem:
                break
            tokens = _TOKEN.findall(text)
            if any(t not in mappings[path] for t in tokens) or len(tokens) != len(set(tokens)):
                problem = "proposal_invented_or_duplicated_placeholders"
            elif screen(_TOKEN.sub("", text)):
                problem = "proposal_contains_protected_data_or_secrets"
        if problem:
            return self._refuse(who, req, problem, REFACTOR_ACTION)
        if not proposed:
            event = self._event(who, req, "allow", "no_change_proposed", REFACTOR_ACTION)
            return {"status": "no_change", "reason": "no_change_proposed", "proposal": None,
                    "event_id": event["event_id"]}

        proposal_id = f"prop-{uuid.uuid4().hex[:12]}"
        files, added, removed, diff = {}, 0, 0, []
        for path, text in proposed.items():
            after = text
            for token, value in mappings[path].items():
                after = after.replace(token, value)
            a, r = _diff_stats(req.files[path], after)
            added, removed = added + a, removed + r
            files[path] = {"after": after, "sent": redacted[path], "returned": text}
            # The human reviewer sees the diff of the real code; the model only ever saw redacted code.
            diff += list(difflib.unified_diff(req.files[path].splitlines(), after.splitlines(),
                                              f"a/{path}", f"b/{path}", lineterm=""))
        model = self.registry.models[req.model_name]
        reason = (f"model={model.name}; hosting={model.hosting}; redactions={sum(counts.values())}; "
                  f"files={len(files)}; lines_added={added}; lines_removed={removed}; pending_human_decision")
        event = self._event(who, req, "allow", reason, REFACTOR_ACTION, proposal_id)
        self.proposals[proposal_id] = {"id": proposal_id, "change_id": req.change_id, "developer": who,
                                       "organization": req.organization, "department": req.department,
                                       "data_level": req.data_level, "files": files, "decided": None}
        usage = {"change_id": req.change_id, "agent": self.agent, "on_behalf_of": who, "model": model.name,
                 "hosting": model.hosting, "data_level": req.data_level, "kind": "refactor",
                 "proposal_id": proposal_id, "files": sorted(files), "redactions": dict(sorted(counts.items())),
                 "lines_added": added, "lines_removed": removed, "advisory": True, "event_id": event["event_id"],
                 "event_hash": event["hash"], "occurred_at": event["occurred_at"]}
        return {"status": "pending_human_decision", "reason": "proposal_held_for_review", "proposal_id": proposal_id,
                "diff": "\n".join(diff), "usage": usage, "sent": redacted, "event_id": event["event_id"]}

    def decide(self, proposal_id: str, reviewer: Principal, accept: bool) -> dict:
        """A person with the developer role in the repository's department accepts or rejects a proposal.
        Returns the accepted files' text for the caller to apply; the framework does not write code."""
        prop = self.proposals.get(proposal_id)
        if prop is None:
            raise KeyError("unknown proposal")
        if prop["decided"] is not None:
            raise ValueError("proposal already decided")
        decision = self.policy.evaluate(Request(reviewer, REFACTOR_ACTION, prop["organization"], prop["department"],
                                                prop["department"], proposal_id, prop["data_level"]))
        ok = decision.allowed and reviewer.kind == "person"
        reason = ("human_accepted" if accept else "human_rejected") if ok else (decision.reason if reviewer.kind ==
                                                                               "person" else "reviewer_must_be_a_person")
        self.audit.emit(actor=reviewer.person_key, actor_type=reviewer.kind, action=REFACTOR_ACTION,
                        outcome="info" if ok else "deny", reason=reason, organization=prop["organization"],
                        department=prop["department"], resource_id=proposal_id, data_level=prop["data_level"],
                        source_module=SOURCE_MODULE, policy_version=self.policy.VERSION,
                        correlation_id=prop["change_id"])
        if not ok:
            return {"status": "refused", "reason": reason, "files": {}}
        prop["decided"] = {"by": reviewer.person_key, "accepted": accept}
        return {"status": "accepted" if accept else "rejected", "reason": reason, "decided_by": reviewer.person_key,
                "files": {p: f["after"] for p, f in prop["files"].items()} if accept else {}}


def ai_usage_for_change(audit: AuditTrail, change_id: str) -> list:
    """AI reviews and AI-proposed refactorings for a change, read from the audit trail (not from the author's
    declaration). Each entry is one allowed AI-agent event."""
    return [{"change_id": e["correlation_id"], "agent": e["actor"], "on_behalf_of": e["on_behalf_of"],
             "kind": "refactor" if e["action"] == REFACTOR_ACTION else "review",
             "event_id": e["event_id"], "reason": e["reason"], "occurred_at": e["occurred_at"]}
            for e in audit.list_events()
            if e["action"] in AI_ACTIONS and e["actor_type"] == "ai_agent" and e["outcome"] == "allow"
            and e["correlation_id"] == change_id]


def refactoring_metrics(audit: AuditTrail, ai_assisted_changes, files_before: dict | None = None,
                        files_after: dict | None = None) -> dict:
    """Measures the Years 1-2 milestone "embed LLM-assisted refactoring tools" (Exh. 7 at 13), from the audit trail.

    ai_assisted_changes: the change tickets in which AI tools were used to change code (for example, every release
    manifest with ``ai_assisted: true`` in the pilot workflows). A change counts as governed when its AI refactoring
    went through the governed path (an AI-agent event for the change is in the audit trail) and every proposal the
    path held for it was accepted or rejected by a person.

    files_before / files_after: optional {path: text} of the pilot code before and after the accepted proposals were
    applied; when given, the effect is measured as the review rule's security findings before and after.
    """
    events = audit.list_events()
    held, decided, refused, touched = {}, {}, Counter(), set()
    for e in events:
        if e["action"] != REFACTOR_ACTION:
            continue
        if e["actor_type"] == "ai_agent":
            touched.add(e["correlation_id"])
            if e["outcome"] == "allow" and e["reason"].endswith("pending_human_decision"):
                held[e["resource_id"]] = e["correlation_id"]
            elif e["outcome"] == "deny":
                refused[e["reason"]] += 1
        elif e["actor_type"] == "person" and e["outcome"] == "info" and e["reason"] in ("human_accepted",
                                                                                         "human_rejected"):
            decided[e["resource_id"]] = e["reason"] == "human_accepted"
    changes = sorted(set(ai_assisted_changes))
    undecided_by_change = Counter(c for p, c in held.items() if p not in decided)
    governed = [c for c in changes if c in touched and not undecided_by_change[c]]
    accepted = sum(1 for p in held if decided.get(p) is True)
    rejected = sum(1 for p in held if decided.get(p) is False)
    out = {
        "ai_assisted_changes": len(changes), "governed_changes": len(governed),
        "governance_coverage_pct": round(100 * len(governed) / len(changes), 1) if changes else 0.0,
        "ungoverned_changes": [c for c in changes if c not in governed],
        "proposals_held": len(held), "accepted": accepted, "rejected": rejected,
        "awaiting_decision": len(held) - accepted - rejected,
        "refused_by_path": sum(refused.values()), "refusal_reasons": dict(sorted(refused.items())),
        "acceptance_rate_pct": round(100 * accepted / (accepted + rejected), 1) if accepted + rejected else None,
    }
    if files_before is not None and files_after is not None:
        before = sum(len(review_source(t)) for t in files_before.values())
        after = sum(len(review_source(t)) for t in files_after.values())
        out.update(findings_before=before, findings_after=after, findings_fixed=before - after)
    return out
