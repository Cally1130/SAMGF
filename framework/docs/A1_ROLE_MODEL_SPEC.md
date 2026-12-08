# A1. Institutional Role and Permission Reference Model: specification

## Purpose
One definition of who may do what, used by every application, instead of role
checks rebuilt inside each application.

## Policy file (policy-as-code)
A versioned JSON file, reviewed and tested like code (`src/samgf/policies/reference-policy.json`).

| Section | Meaning |
|---|---|
| `policy_id`, `version` | Identify the policy; every decision and audit event records `policy_id@version`. |
| `data_levels` | Protection levels 1 (lowest) to 4 (highest). Map them to your institution's classification. |
| `permissions` | Declared actions, as `resource:verb` (e.g. `record:read`). Nothing undeclared can be granted. |
| `roles` | Each role's `permissions`, `inherits` (other roles), `max_data_level`, and for administrators `may_grant`. |
| `explicit_deny` | Permissions removed from a role even if inherited. |
| `separation_of_duties` | Pairs of permissions one person may not exercise on the same item (e.g. submit and approve). |
| `service_accounts` | Non-human accounts: fixed permissions, a data-level ceiling, an owner role and required `scopes` (one organization each, its departments or `["*"]`, and optional resource-identifier prefixes). A service account without scopes is rejected. |
| `ai_agents` | AI tools: permissions, data-level ceiling, and `requires_delegation` (always true). |
| `field_access` | Minimum disclosure: for each record type, the fields each role (or AI agent) may see. `"*"` means every field. A role also sees the fields of the roles it inherits. |
| `tests` | Expected allow/deny cases, and expected visible fields for a role and record type, run by `samgf policy test` and in CI. |

## Decision rules (`src/samgf/policy.py`)
1. Deny by default.
2. The actor must be verified and active (identity comes from the institution's identity provider through an adapter).
3. Scope comes from the stored resource (organization, department, data level), never from the request alone.
4. A person needs an enabled membership in that department whose role holds the permission, at or above the resource's data level.
5. A service account is limited to its declared permissions, data level and scopes: a request outside its organization, departments or resource prefixes is denied (`service_account_out_of_scope`).
6. **An AI agent acts only on behalf of an active, verified person.** Its effective access is the intersection of its own scope and that person's access: it never exceeds the user it assists, or its own ceiling.
7. Every decision, allowed or denied, is written as an A2 audit event.
8. **Only the fields a role needs are returned.** After access to a record is allowed, `field_access` decides which of its fields are returned. An AI agent sees no more than the person it acts for and, if the record type names the agent, no more than the agent's own list. The audit event names the fields released and withheld, never their values. A record whose type has no field rules is returned whole, so an organization adopts field rules one record type at a time.

## AI code review
The `developer` role holds `code:ai_review`, and the `code-review-assistant` agent may exercise it only on
behalf of an active developer, for code at or below data level 2. The governed path that uses this is
described in the B3 guidelines.

## Delegated administration
A role with `membership:grant` and a `may_grant` list (in the reference policy, `app_admin`) lets an
application owner grant or revoke only the listed roles, only in their own department. Each change is
an audit event. This is what removes routine access-change requests from IT (target 6).

## Provisioning (who may create people and give roles)
- **Governed entry points** (`service.py`): `provision_person` and `provision_membership` need `identity:provision`
  in the organization and department concerned. In the reference policy, that is the `security_officer` role or
  the scoped `svc-directory-sync` account. AI agents never provision, and nobody provisions their own account.
  Every attempt, allowed or refused, is an audit event (`source_module` `identity-provisioning`).
- **Delegated administration** (`grant_role`) stays limited to the `may_grant` list.
- **Bootstrap only:** `create_or_update_person`, `assign_role` and `insert_synthetic_record`
  (`GovernanceService.BOOTSTRAP_ONLY`) write without a caller check. They are for installation, tests and
  synthetic fixtures run by trusted setup code. An application must not expose them to users or API clients;
  Python cannot prevent a call, so this boundary is the deploying organization's to keep.

## Validation (`validate_policy`)
Rejects undeclared permissions, unknown inherited or grantable roles, inheritance cycles, data-level
ceilings outside the declared levels, malformed separation-of-duties rules, AI agents that do not
require delegation, service accounts without a scope (or with a wildcard organization), and malformed field rules.

## Adapting it
Replace the role names, permissions and levels with your own; keep the structure. Add a test case for
every rule you rely on. Treat a policy change as a protected change: the B1 gate requires a security
approval for changes under `policies/`.
