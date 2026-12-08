"""Deliverable A1: Institutional Role and Permission Reference Model.

Roles, permissions, data-level boundaries, field-level access (which fields of a
record type each role may see), explicit denies, separation-of-duties rules,
service accounts and AI agents are declared once in a versioned policy
file (policy-as-code), validated, and tested before use. Applications ask this
model for decisions instead of re-implementing role checks themselves.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path


class PolicyError(ValueError):
    """Raised when a policy file is structurally invalid."""


@dataclass(frozen=True)
class RoleModel:
    policy_id: str
    version: str
    data_levels: dict
    permissions: dict
    roles: dict
    explicit_deny: tuple = ()
    separation_of_duties: tuple = ()
    service_accounts: dict = field(default_factory=dict)
    ai_agents: dict = field(default_factory=dict)
    field_access: dict = field(default_factory=dict)
    tests: tuple = ()

    # ---------- loading ----------
    @classmethod
    def from_dict(cls, raw: dict) -> "RoleModel":
        errors = validate_policy(raw)
        if errors:
            raise PolicyError("; ".join(errors))
        return cls(
            policy_id=raw["policy_id"], version=raw["version"],
            data_levels={int(k): v for k, v in raw["data_levels"].items()},
            permissions=dict(raw["permissions"]), roles=dict(raw["roles"]),
            explicit_deny=tuple(raw.get("explicit_deny", [])),
            separation_of_duties=tuple(raw.get("separation_of_duties", [])),
            service_accounts=dict(raw.get("service_accounts", {})),
            ai_agents=dict(raw.get("ai_agents", {})),
            field_access={t: dict(v) for t, v in raw.get("field_access", {}).items()},
            tests=tuple(raw.get("tests", [])),
        )

    @classmethod
    def from_file(cls, path) -> "RoleModel":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def reference(cls) -> "RoleModel":
        text = resources.files("samgf").joinpath("policies/reference-policy.json").read_text(encoding="utf-8")
        return cls.from_dict(json.loads(text))

    # ---------- queries ----------
    def role_permissions(self, role: str) -> frozenset:
        """Permissions of a role, including inherited ones, minus explicit denies."""
        perms = set(_expand(self.roles, role, set()))
        denied = {d["permission"] for d in self.explicit_deny if d["role"] == role}
        return frozenset(perms - denied)

    def role_max_level(self, role: str) -> int:
        return int(self.roles.get(role, {}).get("max_data_level", 0))

    def roles_allow(self, roles, permission: str, data_level: int = 1) -> bool:
        return any(permission in self.role_permissions(r) and data_level <= self.role_max_level(r)
                   for r in roles if r in self.roles)

    def agent_allows(self, agent: str, delegator_roles, permission: str, data_level: int = 1) -> bool:
        """An AI agent acts only on behalf of a user and never beyond that user or its own scope."""
        spec = self.ai_agents.get(agent)
        if spec is None:
            return False
        if spec.get("requires_delegation", True) and not delegator_roles:
            return False
        within_agent = permission in spec["permissions"] and data_level <= int(spec["max_data_level"])
        within_user = self.roles_allow(delegator_roles, permission, data_level)
        return within_agent and within_user

    def service_account_allows(self, account: str, permission: str, data_level: int = 1) -> bool:
        spec = self.service_accounts.get(account)
        return bool(spec) and permission in spec["permissions"] and data_level <= int(spec["max_data_level"])

    def service_account_in_scope(self, account: str, organization: str, department: str,
                                 resource_id: str = "") -> bool:
        """A service account acts only inside the scopes it declares: an organization, its departments ("*" = all
        departments of that organization) and, optionally, resource-identifier prefixes. No scopes = no access."""
        for scope in self.service_accounts.get(account, {}).get("scopes", []):
            if scope.get("organization") != organization:
                continue
            depts = scope.get("departments", [])
            if "*" not in depts and department not in depts:
                continue
            prefixes = scope.get("resource_prefixes")
            if prefixes and not any(resource_id.startswith(p) for p in prefixes):
                continue
            return True
        return False

    def can_grant(self, granter_roles, role: str) -> bool:
        """Delegated administration: an app_admin may grant only the roles listed in may_grant."""
        return any(role in self.roles.get(r, {}).get("may_grant", []) and
                   "membership:grant" in self.role_permissions(r) for r in granter_roles)

    def sod_conflicts(self, permission_a: str, permission_b: str) -> list:
        pair = {permission_a, permission_b}
        return [r["id"] for r in self.separation_of_duties if pair == set(r["permissions"])]

    def visible_fields(self, record_type: str, roles, agent: str = ""):
        """Minimum disclosure: the fields of a record type that the given roles may see.

        Returns None when the policy declares no field rules for the record type (the whole record is returned,
        as before field rules existed), or a set of field names ("*" = every field). A role also sees the fields
        of the roles it inherits. An AI agent sees no more than its delegating user and, if the record type
        names the agent, no more than the fields listed for it."""
        rules = self.field_access.get(record_type) if record_type else None
        if rules is None:
            return None
        seen = set()
        for r in roles:
            for name in _lineage(self.roles, r, set()):
                seen.update(rules.get(name, []))
        if agent and agent in rules:
            seen = set(rules[agent]) if "*" in seen else seen & set(rules[agent])
        return seen

    def run_tests(self) -> list:
        """Run the policy's own test cases. Returns one result per test."""
        results = []
        for t in self.tests:
            s = t["subject"]
            if "record_type" in t:   # field-level test: which requested fields the roles may see
                vis = self.visible_fields(t["record_type"], s.get("roles", []))
                got = sorted(t["fields"]) if vis is None or "*" in vis else sorted(f for f in t["fields"] if f in vis)
                want = sorted(t["expect_fields"])
                results.append({"name": t["name"], "expected": want, "got": got, "passed": got == want})
                continue
            if "service_account" in s:
                ok = (self.service_account_allows(s["service_account"], t["permission"], t.get("data_level", 1))
                      and self.service_account_in_scope(s["service_account"], s.get("organization", ""),
                                                        s.get("department", ""), s.get("resource_id", "")))
            elif "agent" in s:
                ok = self.agent_allows(s["agent"], s.get("delegator_roles", []), t["permission"], t.get("data_level", 1))
            else:
                ok = self.roles_allow(s.get("roles", []), t["permission"], t.get("data_level", 1))
            got = "allow" if ok else "deny"
            results.append({"name": t["name"], "expected": t["expect"], "got": got, "passed": got == t["expect"]})
        return results


def _expand(roles: dict, role: str, seen: set):
    if role in seen or role not in roles:
        return set()
    seen = seen | {role}
    spec = roles[role]
    perms = set(spec.get("permissions", []))
    for parent in spec.get("inherits", []):
        perms |= _expand(roles, parent, seen)
    return perms


def validate_policy(raw: dict) -> list:
    """Structural validation. Returns a list of error strings (empty when valid)."""
    errors = []
    for key in ("policy_id", "version", "data_levels", "permissions", "roles"):
        if key not in raw:
            errors.append(f"missing '{key}'")
    if errors:
        return errors
    levels = {int(k) for k in raw["data_levels"]}
    perms = set(raw["permissions"]) | {"release:author"}  # release:author is an implicit actor fact used by SOD
    roles = raw["roles"]
    for name, spec in roles.items():
        for p in spec.get("permissions", []):
            if p not in perms:
                errors.append(f"role '{name}' uses undeclared permission '{p}'")
        for parent in spec.get("inherits", []):
            if parent not in roles:
                errors.append(f"role '{name}' inherits unknown role '{parent}'")
        for g in spec.get("may_grant", []):
            if g not in roles:
                errors.append(f"role '{name}' may grant unknown role '{g}'")
        if int(spec.get("max_data_level", 0)) not in levels:
            errors.append(f"role '{name}' has a max_data_level outside data_levels")
        if _has_cycle(roles, name):
            errors.append(f"role '{name}' has an inheritance cycle")
    for d in raw.get("explicit_deny", []):
        if d.get("role") not in roles or d.get("permission") not in perms:
            errors.append(f"explicit_deny entry references unknown role or permission: {d}")
    for r in raw.get("separation_of_duties", []):
        if len(r.get("permissions", [])) != 2 or any(p not in perms for p in r["permissions"]):
            errors.append(f"separation_of_duties rule '{r.get('id')}' must name two declared permissions")
    for kind in ("service_accounts", "ai_agents"):
        for name, spec in raw.get(kind, {}).items():
            for p in spec.get("permissions", []):
                if p not in perms:
                    errors.append(f"{kind} '{name}' uses undeclared permission '{p}'")
            if int(spec.get("max_data_level", 0)) not in levels:
                errors.append(f"{kind} '{name}' has a max_data_level outside data_levels")
    for name, spec in raw.get("service_accounts", {}).items():
        scopes = spec.get("scopes")
        if not isinstance(scopes, list) or not scopes:
            errors.append(f"service_accounts '{name}' must declare at least one scope (organization and departments)")
            continue
        for sc in scopes:
            if not isinstance(sc, dict) or not sc.get("organization") or "*" == sc.get("organization"):
                errors.append(f"service_accounts '{name}' scope must name one organization: {sc}")
            elif not isinstance(sc.get("departments"), list) or not sc["departments"]:
                errors.append(f"service_accounts '{name}' scope must list departments (or [\"*\"]): {sc}")
            elif "resource_prefixes" in sc and (not isinstance(sc["resource_prefixes"], list)
                                                or not all(isinstance(p, str) and p for p in sc["resource_prefixes"])):
                errors.append(f"service_accounts '{name}' resource_prefixes must be a list of prefixes")
    principals = set(roles) | set(raw.get("ai_agents", {})) | set(raw.get("service_accounts", {}))
    for rtype, rules in raw.get("field_access", {}).items():
        if not isinstance(rules, dict):
            errors.append(f"field_access '{rtype}' must map roles to field lists")
            continue
        for who, fields in rules.items():
            if who not in principals:
                errors.append(f"field_access '{rtype}' names unknown role or agent '{who}'")
            if not isinstance(fields, list) or not all(isinstance(f, str) and f for f in fields):
                errors.append(f"field_access '{rtype}' for '{who}' must be a list of field names")
    for name, spec in raw.get("ai_agents", {}).items():
        if not spec.get("requires_delegation", True):
            errors.append(f"ai_agent '{name}' must act on behalf of a user (requires_delegation)")
    return errors


def _lineage(roles: dict, role: str, seen: set) -> list:
    """The role and every role it inherits."""
    if role in seen or role not in roles:
        return []
    seen.add(role)
    out = [role]
    for parent in roles[role].get("inherits", []):
        out += _lineage(roles, parent, seen)
    return out


def _has_cycle(roles: dict, start: str) -> bool:
    stack, seen = [(start, ())], set()
    while stack:
        node, path = stack.pop()
        for parent in roles.get(node, {}).get("inherits", []):
            if parent == start or parent in path:
                return True
            if (parent, node) not in seen:
                seen.add((parent, node))
                stack.append((parent, path + (node,)))
    return False
