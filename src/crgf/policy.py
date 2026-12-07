"""Explicit deny-by-default organization/department/role/resource authorization."""
from .models import Decision, Request

class PolicyEngine:
    VERSION = "research-v1"
    PERMISSIONS = {
        "reader": frozenset({"record:read"}),
        "editor": frozenset({"record:read", "record:write"}),
        "auditor": frozenset({"audit:read"}),
    }

    def __init__(self, database):
        self.db = database

    def evaluate(self, request: Request) -> Decision:
        def deny(reason):
            return Decision(False, reason, self.VERSION)
        if not request.actor.person_key or not request.actor.active:
            return deny("inactive_or_missing_identity")
        if not request.organization or not request.department or not request.resource_department:
            return deny("missing_scope")
        if request.department != request.resource_department:
            return deny("department_scope_mismatch")
        person = self.db.connection.execute("SELECT active FROM people WHERE person_key=?", (request.actor.person_key,)).fetchone()
        if person is None or not person["active"]:
            return deny("account_not_active")
        rows = self.db.connection.execute(
            "SELECT role FROM memberships WHERE person_key=? AND organization=? AND department=? AND enabled=1",
            (request.actor.person_key, request.organization, request.department)).fetchall()
        if not rows:
            return deny("no_active_department_membership")
        if not any(request.action in self.PERMISSIONS.get(r["role"], frozenset()) for r in rows):
            return deny("role_does_not_permit_action")
        return Decision(True, "authorized", self.VERSION)
