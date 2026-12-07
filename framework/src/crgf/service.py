"""Facade: every resource read/write and every role change passes through policy and audit."""
from __future__ import annotations

import json

from .audit import AuditTrail
from .models import Request
from .policy import PolicyEngine


class AccessDenied(PermissionError):
    pass


class GovernanceService:
    def __init__(self, db, model=None, module: str = "records-service"):
        self.db = db
        self.policy = PolicyEngine(db, model)
        self.audit = AuditTrail(db)
        self.module = module

    def create_or_update_person(self, person_key, active=True):
        if not person_key:
            raise ValueError("person_key required")
        with self.db.transaction() as c:
            c.execute("INSERT INTO people VALUES (?,?) ON CONFLICT(person_key) DO UPDATE SET active=excluded.active",
                      (person_key, int(active)))

    def assign_role(self, person_key, organization, department, role, enabled=True):
        """Administrator setup path (trusted provisioning). Delegated changes use grant_role."""
        if role not in self.policy.model.roles:
            raise ValueError("unknown role")
        if not organization or not department:
            raise ValueError("scope required")
        with self.db.transaction() as c:
            c.execute("""INSERT INTO memberships VALUES(?,?,?,?,?) ON CONFLICT(person_key, organization, department, role)
            DO UPDATE SET enabled=excluded.enabled""", (person_key, organization, department, role, int(enabled)))

    def grant_role(self, granter, person_key, organization, department, role, enabled=True):
        """Delegated administration (A1 'may_grant'): an application owner manages its own users
        within its department, without an IT request, and every change is audited."""
        granter_roles = self.policy.roles_in(granter.person_key, organization, department)
        req = Request(granter, "membership:grant", organization, department, department, f"{person_key}:{role}")
        decision = self.policy.evaluate(req)
        allowed = decision.allowed and self.policy.model.can_grant(granter_roles, role)
        reason = decision.reason if not decision.allowed else ("authorized" if allowed else "role_not_delegable")
        self.audit.emit(actor=granter.person_key, actor_type=granter.kind, action="membership:grant",
                        outcome="allow" if allowed else "deny", reason=reason, organization=organization,
                        department=department, resource_id=f"{person_key}:{role}:{'on' if enabled else 'off'}",
                        source_module="role-administration", policy_version=decision.policy_version)
        if not allowed:
            raise AccessDenied("not permitted to grant this role")
        self.assign_role(person_key, organization, department, role, enabled)

    def insert_synthetic_record(self, record_id, organization, department, payload, data_level=1):
        """Administrator-only fixture setup; never expose as unauthenticated API."""
        with self.db.transaction() as c:
            c.execute("INSERT INTO records (record_id, organization, department, payload, data_level) VALUES (?,?,?,?,?)",
                      (record_id, organization, department, json.dumps(payload), int(data_level)))

    def _request(self, actor, action, record_id, claimed_department):
        row = self.db.connection.execute("SELECT * FROM records WHERE record_id=?", (record_id,)).fetchone()
        # Scope MUST come from the persisted record, never from a client-controlled department alone.
        org = row["organization"] if row else "__absent__"
        dept = row["department"] if row else "__absent__"
        level = row["data_level"] if row else 4
        return row, Request(actor, action, org, claimed_department, dept, record_id, level)

    def get_record(self, actor, record_id, claimed_department):
        row, request = self._request(actor, "record:read", record_id, claimed_department)
        decision = self.policy.evaluate(request)
        self.audit.record(request, decision, self.module)
        if not decision.allowed or row is None:
            raise AccessDenied("not authorized or record not found")
        # explicit DTO allowlist (do not return the whole stored entity)
        return {"id": row["record_id"], "department": row["department"], "data": json.loads(row["payload"])}

    def put_record(self, actor, record_id, claimed_department, payload):
        row, req = self._request(actor, "record:write", record_id, claimed_department)
        decision = self.policy.evaluate(req)
        self.audit.record(req, decision, self.module)
        if not decision.allowed or row is None:
            raise AccessDenied("not authorized or record not found")
        if not isinstance(payload, dict) or len(json.dumps(payload)) > 5000:
            raise ValueError("invalid payload")
        with self.db.transaction() as c:
            c.execute("UPDATE records SET payload=? WHERE record_id=?", (json.dumps(payload), record_id))
