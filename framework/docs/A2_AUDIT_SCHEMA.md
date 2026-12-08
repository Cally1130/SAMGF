# A2. Audit Traceability Schema

Schema: `src/samgf/schemas/audit-event.schema.json` (`samgf.audit/1.0`). Library: `src/samgf/audit.py`.

## Event content

| Question | Field |
|---|---|
| Who | `actor.id`, `actor.type` (person, service, ai_agent), `actor.on_behalf_of` (required when an AI agent's action is allowed) |
| What | `action` (a declared A1 permission), `reason` |
| When | `occurred_at` (UTC, ISO-8601) |
| Where | `resource.organization`, `resource.department`, `resource.id`, `source.module` |
| Outcome | `outcome` (allow, deny, error, info) |
| Data category | `resource.data_level` (1-4) |
| Under which rules | `policy_version` |
| Linking | `correlation_id` (e.g. workflow instance, change ticket) |
| Integrity | `integrity.prev_hash`, `integrity.hash` (SHA-256 chain) |

Denied actions are logged as well as allowed ones.

## Integrity
Each event's hash covers its content and the previous event's hash. `verify_chain()` recomputes the chain
and reports the first altered or missing event. This makes tampering **detectable**, not impossible:
production use still needs an append-only, access-controlled store with retention rules.

## Coverage
`module_coverage(modules)` gives the share of integrated modules that emit A2 events (target 9).

## Mapping to requirements
The schema is designed to support the following requirements. It is a mapping for planning, not a claim
of compliance; each institution's compliance staff decide whether its use meets them.

| Requirement | How the schema supports it |
|---|---|
| HIPAA Security Rule, 45 CFR 164.312(b), audit controls ("record and examine activity in information systems that contain or use electronic protected health information") | Every access decision to a resource is recorded with actor, action, resource, time and outcome; `export_events()` supports review. |
| NIST SP 800-53 Rev. 5 AU-2, Event Logging | Event types are the declared A1 permissions plus lifecycle, workflow, release and drift events. |
| NIST SP 800-53 Rev. 5 AU-3, Content of Audit Records (type, time, location, source, outcome, identity) | `action`, `occurred_at`, `resource`/`source.module`, `outcome`, `actor`. |
| NIST SP 800-53 Rev. 5 AU-9, Protection of Audit Information (partial) | The hash chain detects modification; storage protection is the deployment's responsibility. |

Check the current text of each requirement before citing this mapping.
