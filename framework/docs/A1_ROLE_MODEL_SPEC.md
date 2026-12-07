# A1. Institutional Role and Permission Reference Model: specification

## Purpose
One definition of who may do what, used by every application, instead of role
checks rebuilt inside each application.

## Policy file (policy-as-code)
A versioned JSON file, reviewed and tested like code (`src/crgf/policies/reference-policy.json`).

| Section | Meaning |
|---|---|
| `policy_id`, `version` | Identify the policy; every decision and audit event records `policy_id@version`. |
| `data_levels` | Protection levels 1 (lowest) to 4 (highest). Map them to your institution's classification. |
| `permissions` | Declared actions, as `resource:verb` (e.g. `record:read`). Nothing undeclared can be granted. |
| `roles` | Each role's `permissions`, `inherits` (other roles), `max_data_level`, and for administrators `may_grant`. |
| `explicit_deny` | Permissions removed from a role even if inherited. |
| `separation_of_duties` | Pairs of permissions one person may not exercise on the same item (e.g. submit and approve). |
| `service_accounts` | Non-human accounts: fixed permissions, a data-level ceiling and an owner role. |
| `ai_agents` | AI tools: permissions, data-level ceiling, and `requires_delegation` (always true). |
| `tests` | Expected allow/deny cases, run by `crgf policy test` and in CI. |

## Decision rules (`src/crgf/policy.py`)
1. Deny by default.
2. The actor must be verified and active (identity comes from the institution's identity provider through an adapter).
3. Scope comes from the stored resource (organization, department, data level), never from the request alone.
4. A person needs an enabled membership in that department whose role holds the permission, at or above the resource's data level.
5. A service account is limited to its declared permissions and data level.
6. **An AI agent acts only on behalf of an active, verified person.** Its effective access is the intersection of its own scope and that person's access: it never exceeds the user it assists, or its own ceiling.
7. Every decision, allowed or denied, is written as an A2 audit event.

## Delegated administration
A role with `membership:grant` and a `may_grant` list (in the reference policy, `app_admin`) lets an
application owner grant or revoke only the listed roles, only in their own department. Each change is
an audit event. This is what removes routine access-change requests from IT (target 6).

## Validation (`validate_policy`)
Rejects undeclared permissions, unknown inherited or grantable roles, inheritance cycles, data-level
ceilings outside the declared levels, malformed separation-of-duties rules, and AI agents that do not
require delegation.

## Adapting it
Replace the role names, permissions and levels with your own; keep the structure. Add a test case for
every rule you rely on. Treat a policy change as a protected change: the B1 gate requires a security
approval for changes under `policies/`.
