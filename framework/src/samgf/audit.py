"""Deliverable A2: Audit Traceability Schema and logging library.

Every security-relevant decision is written as one structured event that records
who, what, when, where, the outcome and the data category. Events are chained
by SHA-256 hash so later modification or deletion of a stored event is
detectable by ``verify_chain``. (Detection is not prevention: production use
still needs an append-only, access-controlled audit store.)
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from importlib import resources

SCHEMA_VERSION = "samgf.audit/1.0"
GENESIS = "0" * 64
OUTCOMES = ("allow", "deny", "error", "info")
ACTOR_TYPES = ("person", "service", "ai_agent")

# Fields hashed into the chain, in a fixed order.
_HASHED = ("event_id", "schema_version", "occurred_at", "actor", "actor_type", "on_behalf_of", "action",
           "outcome", "organization", "department", "resource_id", "data_level", "source_module",
           "reason", "policy_version", "correlation_id", "prev_hash")


def _digest(fields: dict) -> str:
    canonical = json.dumps({k: fields[k] for k in _HASHED}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_schema() -> dict:
    return json.loads(resources.files("samgf").joinpath("schemas/audit-event.schema.json").read_text(encoding="utf-8"))


def validate_event(event: dict) -> list:
    """Check an A2-shaped event against the schema's required fields and enumerations."""
    schema = load_schema()
    errors = [f"missing '{k}'" for k in schema["required"] if k not in event]
    if errors:
        return errors
    if event["schema_version"] != SCHEMA_VERSION:
        errors.append("unknown schema_version")
    if event["outcome"] not in OUTCOMES:
        errors.append("invalid outcome")
    if event["actor"].get("type") not in ACTOR_TYPES:
        errors.append("invalid actor type")
    if event["actor"].get("type") == "ai_agent" and event["outcome"] == "allow" and not event["actor"].get("on_behalf_of"):
        errors.append("an allowed ai_agent action must record on_behalf_of")
    if not (1 <= int(event["resource"].get("data_level", 0)) <= 4):
        errors.append("data_level must be 1..4")
    try:
        datetime.fromisoformat(event["occurred_at"])
    except (TypeError, ValueError):
        errors.append("occurred_at must be ISO-8601")
    return errors


class AuditTrail:
    def __init__(self, database):
        self.db = database

    # ---------- writing ----------
    def emit(self, *, actor: str, actor_type: str, action: str, outcome: str, reason: str,
             organization: str = "", department: str = "", resource_id: str = "", data_level: int = 1,
             source_module: str = "", policy_version: str = "", on_behalf_of: str = "",
             correlation_id: str = "", occurred_at: str | None = None) -> dict:
        """Write one A2 event. ``occurred_at`` may be supplied when replaying synthetic history."""
        if outcome not in OUTCOMES:
            raise ValueError("invalid outcome")
        if actor_type not in ACTOR_TYPES:
            raise ValueError("invalid actor type")
        if actor_type == "ai_agent" and not on_behalf_of and outcome == "allow":
            raise ValueError("an allowed ai_agent action must record on_behalf_of")
        with self.db.transaction() as c:
            last = c.execute("SELECT hash FROM audit_events ORDER BY sequence DESC LIMIT 1").fetchone()
            fields = {
                "event_id": str(uuid.uuid4()), "schema_version": SCHEMA_VERSION,
                "occurred_at": occurred_at or datetime.now(timezone.utc).isoformat(),
                "actor": actor, "actor_type": actor_type, "on_behalf_of": on_behalf_of, "action": action,
                "outcome": outcome, "organization": organization, "department": department,
                "resource_id": resource_id, "data_level": int(data_level), "source_module": source_module,
                "reason": reason, "policy_version": policy_version, "correlation_id": correlation_id,
                "prev_hash": last["hash"] if last else GENESIS,
            }
            fields["hash"] = _digest(fields)
            columns = list(_HASHED) + ["allowed", "hash"]
            c.execute(f"INSERT INTO audit_events ({','.join(columns)}) VALUES ({','.join('?' * len(columns))})",
                      [fields[k] for k in _HASHED] + [int(outcome == "allow"), fields["hash"]])
        return fields

    def record(self, request, decision, source_module: str = "records-service", correlation_id: str = "",
               detail: str = ""):
        """Record a policy decision for a resource request. ``detail`` (for example the names of the fields
        released, never their values) is appended to the reason."""
        return self.emit(actor=request.actor.person_key, actor_type=request.actor.kind,
                         on_behalf_of=request.actor.on_behalf_of, action=request.action,
                         outcome="allow" if decision.allowed else "deny",
                         reason=f"{decision.reason}; {detail}" if detail else decision.reason,
                         organization=request.organization, department=request.resource_department,
                         resource_id=request.resource_id, data_level=request.data_level,
                         source_module=source_module, policy_version=decision.policy_version,
                         correlation_id=correlation_id)

    # ---------- reading ----------
    def list_events(self) -> list:
        return [dict(x) for x in self.db.connection.execute("SELECT * FROM audit_events ORDER BY sequence")]

    def export_events(self) -> list:
        """Events in the nested A2 JSON shape (schemas/audit-event.schema.json)."""
        return [to_a2(r) for r in self.list_events()]

    def verify_chain(self) -> dict:
        """Recompute every hash; report the first broken link, if any."""
        prev = GENESIS
        for row in self.list_events():
            if row["prev_hash"] != prev or _digest(row) != row["hash"]:
                return {"intact": False, "broken_at_sequence": row["sequence"]}
            prev = row["hash"]
        return {"intact": True, "broken_at_sequence": None}

    def coverage(self, expected_actions):
        observed = {r["action"] for r in self.db.connection.execute("SELECT DISTINCT action FROM audit_events")}
        return {"observed": sorted(observed), "missing": sorted(set(expected_actions) - observed),
                "complete_for_expected_set": set(expected_actions) <= observed}

    def module_coverage(self, integrated_modules) -> dict:
        """Share of integrated modules that emit A2 events (roadmap target 9: full coverage)."""
        emitting = {r["source_module"] for r in
                    self.db.connection.execute("SELECT DISTINCT source_module FROM audit_events")}
        modules = sorted(set(integrated_modules))
        covered = [m for m in modules if m in emitting]
        return {"modules": modules, "emitting": covered, "missing": [m for m in modules if m not in emitting],
                "share": (len(covered) / len(modules)) if modules else 0.0}


def to_a2(row: dict) -> dict:
    return {
        "event_id": row["event_id"], "schema_version": row["schema_version"], "occurred_at": row["occurred_at"],
        "actor": {"id": row["actor"], "type": row["actor_type"], "on_behalf_of": row["on_behalf_of"]},
        "action": row["action"], "outcome": row["outcome"], "reason": row["reason"],
        "resource": {"id": row["resource_id"], "organization": row["organization"],
                     "department": row["department"], "data_level": row["data_level"]},
        "source": {"module": row["source_module"]},
        "policy_version": row["policy_version"], "correlation_id": row["correlation_id"],
        "integrity": {"prev_hash": row["prev_hash"], "hash": row["hash"]},
    }
