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

    # ---------- bootstrap only (no caller check) ----------
    # These write directly and do not check the caller. They are for installation, tests and synthetic
    # fixtures, run by trusted setup code. An application must never expose them to users or API clients; it
    # exposes provision_person, provision_membership and grant_role instead, which authorize and audit every change.
    BOOTSTRAP_ONLY = ("create_or_update_person", "assign_role", "insert_synthetic_record")

    def create_or_update_person(self, person_key, active=True):
        """BOOTSTRAP ONLY: trusted setup code. Use provision_person for governed changes."""
        self._write_person(person_key, active)

    def assign_role(self, person_key, organization, department, role, enabled=True):
        """BOOTSTRAP ONLY: trusted setup code. Use provision_membership or grant_role for governed changes."""
        self._write_membership(person_key, organization, department, role, enabled)

    def _write_person(self, person_key, active=True):
        if not person_key:
            raise ValueError("person_key required")
        with self.db.transaction() as c:
            c.execute("INSERT INTO people VALUES (?,?) ON CONFLICT(person_key) DO UPDATE SET active=excluded.active",
                      (person_key, int(active)))

    def _write_membership(self, person_key, organization, department, role, enabled=True):
        if role not in self.policy.model.roles:
            raise ValueError("unknown role")
        if not organization or not department:
            raise ValueError("scope required")
        with self.db.transaction() as c:
            c.execute("""INSERT INTO memberships VALUES(?,?,?,?,?) ON CONFLICT(person_key, organization, department, role)
            DO UPDATE SET enabled=excluded.enabled""", (person_key, organization, department, role, int(enabled)))

    # ---------- governed provisioning (A1): authorized and audited ----------
    def _provisioning_decision(self, actor, person_key, organization, department, resource_id):
        """Who may provision: a person or a scoped service account holding identity:provision in that organization
        and department. AI agents never provision, and nobody provisions their own account."""
        if actor.kind == "ai_agent":
            return False, "ai_agent_cannot_provision", self.policy.VERSION
        if actor.person_key == person_key:
            return False, "self_provisioning_not_allowed", self.policy.VERSION
        decision = self.policy.evaluate(Request(actor, "identity:provision", organization, department, department,
                                                resource_id, 2))
        return decision.allowed, decision.reason, decision.policy_version

    def _provision(self, actor, person_key, organization, department, resource_id, write, correlation_id):
        allowed, reason, version = self._provisioning_decision(actor, person_key, organization, department,
                                                               resource_id)
        self.audit.emit(actor=actor.person_key or "unknown", actor_type=actor.kind,
                        on_behalf_of=actor.on_behalf_of, action="identity:provision",
                        outcome="allow" if allowed else "deny", reason=reason, organization=organization,
                        department=department, resource_id=resource_id, data_level=2,
                        source_module="identity-provisioning", policy_version=version, correlation_id=correlation_id)
        if not allowed:
            raise AccessDenied(f"provisioning refused: {reason}")
        write()

    def provision_person(self, actor, person_key, organization, department, active=True, correlation_id=""):
        """Create or update a person (for example from the trusted identity source), authorized and audited."""
        if not person_key:
            raise ValueError("person_key required")
        self._provision(actor, person_key, organization, department, f"person:{person_key}:{'active' if active else 'inactive'}",
                        lambda: self._write_person(person_key, active), correlation_id)

    def provision_membership(self, actor, person_key, organization, department, role, enabled=True,
                             correlation_id=""):
        """Give or remove a department role, authorized and audited. Delegated, limited grants use grant_role."""
        if role not in self.policy.model.roles:
            raise ValueError("unknown role")
        if self.db.connection.execute("SELECT 1 FROM people WHERE person_key=?", (person_key,)).fetchone() is None:
            raise ValueError("unknown person: provision the person first")
        self._provision(actor, person_key, organization, department, f"{person_key}:{role}:{'on' if enabled else 'off'}",
                        lambda: self._write_membership(person_key, organization, department, role, enabled),
                        correlation_id)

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
        self._write_membership(person_key, organization, department, role, enabled)

    def insert_synthetic_record(self, record_id, organization, department, payload, data_level=1, record_type=""):
        """Administrator-only fixture setup; never expose as unauthenticated API. ``record_type`` selects the
        field rules (A1 ``field_access``) applied when the record is read."""
        with self.db.transaction() as c:
            c.execute("INSERT INTO records (record_id, organization, department, payload, data_level, record_type) "
                      "VALUES (?,?,?,?,?,?)",
                      (record_id, organization, department, json.dumps(payload), int(data_level), record_type))

    def _request(self, actor, action, record_id, claimed_department):
        row = self.db.connection.execute("SELECT * FROM records WHERE record_id=?", (record_id,)).fetchone()
        # Scope MUST come from the persisted record, never from a client-controlled department alone.
        org = row["organization"] if row else "__absent__"
        dept = row["department"] if row else "__absent__"
        level = row["data_level"] if row else 4
        return row, Request(actor, action, org, claimed_department, dept, record_id, level)

    def _visible_fields(self, actor, row):
        """Field names the actor may see in this record, or None when the record type has no field rules."""
        model = self.policy.model
        if actor.kind == "ai_agent":
            roles = self.policy.roles_in(actor.on_behalf_of, row["organization"], row["department"])
            return model.visible_fields(row["record_type"], roles, agent=actor.person_key)
        if actor.kind == "service":
            return model.visible_fields(row["record_type"], [actor.person_key])
        return model.visible_fields(row["record_type"],
                                    self.policy.roles_in(actor.person_key, row["organization"], row["department"]))

    def get_record(self, actor, record_id, claimed_department):
        """Read one record. Scope and data level are checked against the stored record; then only the fields the
        actor's roles may see are returned (A1 ``field_access``, minimum disclosure), and the names of the released
        and withheld fields, never their values, are written to the audit event."""
        row, request = self._request(actor, "record:read", record_id, claimed_department)
        decision = self.policy.evaluate(request)
        detail, data = "", None
        if decision.allowed and row is not None:
            data = json.loads(row["payload"])
            visible = self._visible_fields(actor, row)
            if visible is not None and "*" in visible:
                detail = f"record_type={row['record_type']}; fields_released=*"
            elif visible is not None:
                withheld = sorted(k for k in data if k not in visible)
                data = {k: v for k, v in data.items() if k in visible}
                detail = (f"record_type={row['record_type']}; fields_released={','.join(sorted(data)) or '-'}; "
                          f"fields_withheld={','.join(withheld) or '-'}")
        self.audit.record(request, decision, self.module, detail=detail)
        if not decision.allowed or row is None:
            raise AccessDenied("not authorized or record not found")
        # explicit response shape: never the stored entity itself
        return {"id": row["record_id"], "department": row["department"], "data": data}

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
