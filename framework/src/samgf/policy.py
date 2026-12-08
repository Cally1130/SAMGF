"""Deny-by-default organization/department/role/data-level authorization.

Decisions come from the Deliverable A1 role model (a versioned policy file),
so the same rules apply in every application that uses this engine.
"""
from __future__ import annotations

from .models import Decision, Request
from .rolemodel import RoleModel


class PolicyEngine:
    def __init__(self, database, model: RoleModel | None = None):
        self.db = database
        self.model = model or RoleModel.reference()

    @property
    def VERSION(self) -> str:
        return f"{self.model.policy_id}@{self.model.version}"

    @property
    def PERMISSIONS(self) -> dict:
        """Role -> effective permissions (kept for callers of the original API)."""
        return {r: self.model.role_permissions(r) for r in self.model.roles}

    def _active(self, person_key: str) -> bool:
        row = self.db.connection.execute("SELECT active FROM people WHERE person_key=?", (person_key,)).fetchone()
        return bool(row and row["active"])

    def roles_in(self, person_key: str, organization: str, department: str) -> list:
        rows = self.db.connection.execute(
            "SELECT role FROM memberships WHERE person_key=? AND organization=? AND department=? AND enabled=1",
            (person_key, organization, department)).fetchall()
        return [r["role"] for r in rows]

    def evaluate(self, request: Request) -> Decision:
        def deny(reason):
            return Decision(False, reason, self.VERSION)

        actor = request.actor
        if not actor.person_key or not actor.active:
            return deny("inactive_or_missing_identity")
        if not request.organization or not request.department or not request.resource_department:
            return deny("missing_scope")
        # Scope comes from the stored resource; a client-claimed department must match it.
        if request.department != request.resource_department:
            return deny("department_scope_mismatch")

        if actor.kind == "service":
            if not self.model.service_account_allows(actor.person_key, request.action, request.data_level):
                return deny("service_account_not_permitted")
            if not self.model.service_account_in_scope(actor.person_key, request.organization,
                                                       request.resource_department, request.resource_id):
                return deny("service_account_out_of_scope")
            return Decision(True, "authorized_service_account", self.VERSION)

        if actor.kind == "ai_agent":
            delegator = actor.on_behalf_of
            if not delegator or not self._active(delegator):
                return deny("agent_without_active_delegator")
            roles = self.roles_in(delegator, request.organization, request.department)
            if not roles:
                return deny("delegator_has_no_department_membership")
            if not self.model.agent_allows(actor.person_key, roles, request.action, request.data_level):
                return deny("agent_scope_exceeded")
            return Decision(True, "authorized_on_behalf_of_user", self.VERSION)

        if not self._active(actor.person_key):
            return deny("account_not_active")
        roles = self.roles_in(actor.person_key, request.organization, request.department)
        if not roles:
            return deny("no_active_department_membership")
        if not any(request.action in self.model.role_permissions(r) for r in roles):
            return deny("role_does_not_permit_action")
        if not self.model.roles_allow(roles, request.action, request.data_level):
            return deny("data_level_exceeds_role")
        return Decision(True, "authorized", self.VERSION)
