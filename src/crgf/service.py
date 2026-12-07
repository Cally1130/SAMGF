"""Facade: all resource reads/writes pass through policy and audit."""
import json
from .models import Request
from .audit import AuditTrail
from .policy import PolicyEngine

class AccessDenied(PermissionError):
    pass

class GovernanceService:
    def __init__(self, db):
        self.db = db
        self.policy = PolicyEngine(db)
        self.audit = AuditTrail(db)

    def create_or_update_person(self, person_key, active=True):
        if not person_key: raise ValueError("person_key required")
        with self.db.transaction() as c:
            c.execute("INSERT INTO people VALUES (?,?) ON CONFLICT(person_key) DO UPDATE SET active=excluded.active",
                      (person_key, int(active)))

    def assign_role(self, person_key, organization, department, role, enabled=True):
        if role not in self.policy.PERMISSIONS: raise ValueError("unknown role")
        if not organization or not department: raise ValueError("scope required")
        with self.db.transaction() as c:
            c.execute("""INSERT INTO memberships VALUES(?,?,?,?,?) ON CONFLICT(person_key, organization, department, role)
            DO UPDATE SET enabled=excluded.enabled""", (person_key, organization, department, role, int(enabled)))

    def insert_synthetic_record(self, record_id, organization, department, payload):
        """Administrator-only fixture setup; never expose as unauthenticated API."""
        with self.db.transaction() as c:
            c.execute("INSERT INTO records VALUES (?,?,?,?)", (record_id,organization,department,json.dumps(payload)))

    def get_record(self, actor, record_id, claimed_department):
        row = self.db.connection.execute("SELECT * FROM records WHERE record_id=?", (record_id,)).fetchone()
        # Scope MUST come from persisted record, never a client-controlled department alone.
        resource_org = row["organization"] if row else "__absent__"
        resource_dept = row["department"] if row else "__absent__"
        request = Request(actor, "record:read", resource_org, claimed_department, resource_dept, record_id)
        decision = self.policy.evaluate(request)
        self.audit.record(request, decision)
        if not decision.allowed or row is None:
            raise AccessDenied("not authorized or record not found")
        # explicit DTO allowlist (do not return whole stored entity)
        return {"id": row["record_id"], "department": row["department"], "data": json.loads(row["payload"])}

    def put_record(self, actor, record_id, claimed_department, payload):
        row = self.db.connection.execute("SELECT * FROM records WHERE record_id=?", (record_id,)).fetchone()
        org = row["organization"] if row else "__absent__"
        dept = row["department"] if row else "__absent__"
        req = Request(actor,"record:write",org,claimed_department,dept,record_id)
        decision = self.policy.evaluate(req)
        self.audit.record(req, decision)
        if not decision.allowed or row is None:
            raise AccessDenied("not authorized or record not found")
        if not isinstance(payload,dict) or len(json.dumps(payload)) > 5000:
            raise ValueError("invalid payload")
        with self.db.transaction() as c:
            c.execute("UPDATE records SET payload=? WHERE record_id=?",(json.dumps(payload),record_id))
