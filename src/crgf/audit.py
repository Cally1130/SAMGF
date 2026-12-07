"""Append-only through service API; logging permission denials as well as grants."""
from datetime import datetime, timezone

class AuditTrail:
    def __init__(self, database): self.db=database

    def record(self, request, decision):
        with self.db.transaction() as c:
            c.execute("""INSERT INTO audit_events
              (occurred_at,actor,action,organization,department,resource_id,allowed,reason,policy_version)
              VALUES(?,?,?,?,?,?,?,?,?)""",
              (datetime.now(timezone.utc).isoformat(), request.actor.person_key,
               request.action, request.organization, request.department,
               request.resource_id, int(decision.allowed), decision.reason, decision.policy_version))

    def list_events(self):
        return [dict(x) for x in self.db.connection.execute("SELECT * FROM audit_events ORDER BY sequence")]

    def coverage(self, expected_actions):
        observed = {r["action"] for r in self.db.connection.execute("SELECT DISTINCT action FROM audit_events")}
        return {"observed": sorted(observed), "missing": sorted(set(expected_actions)-observed),
                "complete_for_expected_set": set(expected_actions) <= observed}
