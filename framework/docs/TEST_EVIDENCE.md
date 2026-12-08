# Test evidence: how the tests connect to the deliverables and the framework's goal

The recorded run is in `framework/test-results/`:
- `test-results.json`: one entry per test (deliverable, outcome, duration), the CLI checks and the run environment;
- `test-results.txt`: the verbose unittest log and CLI output.

Re-create them from the `framework/` folder with `python scripts/record_test_results.py`. Every test uses synthetic data only.

## Recorded run

| Item | Result |
|---|---|
| Run at (UTC) | 2026-12-08 |
| Framework version | 0.3.0, on uncommitted changes to commit 1a5f162 |
| Python | 3.11.6 |
| Unit tests | **86 run, 86 passed**, 0 failed, 0 errors, 0 skipped |
| CLI deliverable checks | **7 of 7 passed** (A1 policy tests, 19 of 19; A1 policy validation; B1 release gate; B3 governed AI review; B3 AI refactoring proposal; C1 template; operations triage) |

## From goal to deliverable to test

The framework's goal: *a secure, AI-assisted digital modernization and governance framework that strengthens
software reliability, institutional security, lifecycle automation, and workforce efficiency across U.S. healthcare
and public-serving organizations.* It is organized in initiatives A-E. The Years 1-2 deliverables below belong to
initiatives A-D. Initiative E (reference architecture and benchmarking) comes in Years 3-5 and has no tests yet.

| Initiative | Goal it serves | Deliverable | Tests passed | What the tests show | Years 1-2 targets it measures |
|---|---|---|---|---|---|
| A. Role, access and audit intelligence | Institutional security | A1 Role and Permission Reference Model | 35 of 35, plus 2 CLI checks | One versioned policy decides access everywhere: deny by default; department and tenant scope comes from the stored record; inactive, revoked and missing-role users are denied; data-level ceilings; inheritance and explicit deny; delegated administration limited and audited; AI agents act only on behalf of a verified user and never beyond that user's access, and AI code review needs the developer role; invalid policies (cycles, unknown roles, agents without delegation) are rejected; lifecycle updates come only from trusted, ordered, non-future events; after access is allowed, only the fields each role may see are returned (an AI agent sees no more than its user), the audit event names the fields released and withheld but never their values, and invalid field rules are rejected; service accounts are refused outside their declared organization, departments and resource prefixes, and a service account without a scope is rejected; people and roles change only through authorized, audited provisioning (untrusted, inactive, AI-agent and self-provisioning requests are refused and audited) | 1, 2, 6 |
| A | Institutional security | A2 Audit Traceability Schema | 7 of 7 | Allowed and denied actions are both logged; events match the schema; changing or deleting an event breaks the hash chain and is detected; allowed AI-agent events must name the delegating user; module coverage is computed | 9 |
| A | Institutional security | A3 Access Anomaly Rules Pack | 1 of 1 | The rules find the injected over-permissioned and dormant accounts in A2 data | 2 |
| B. AI-assisted software lifecycle | Software reliability | B1 Governance-Aware CI/CD Templates | 5 of 5, plus 1 CLI check | A release is blocked without approval and scan evidence, with critical findings, on self-approval, when the artifact digest does not match the file, or when access-control code changes without security approval; a complete manifest passes | 3, 4 |
| B | Software reliability | B2 Release Traceability and Drift Monitoring | 1 of 1 | Configuration drift between releases is detected; a rebuild is verified against the recorded configuration and digest | 4, 5 |
| B | Security in AI-assisted work | B3 Governed AI-Assisted Development | 21 of 21, plus 2 CLI checks | Every AI code review goes through one governed path: the AI agent acts only for an active developer with the developer role, within both their scopes; the model must be approved for the code's data level; protected identifiers and secrets are redacted before any code leaves (a local model is shown to receive only redacted code); each request, allowed, refused or failed, is audited without its content; output is advisory; recorded AI use makes the release gate require a reviewer other than the author and the developer who used the AI tool, and blocks an undeclared or mismatched AI use. AI-proposed refactorings are held until a person with the developer role accepts them; proposals that touch other files, invent placeholders or contain protected data or secrets are refused; the model never sees redacted values, which are restored only in accepted text; refactorings count as AI use at the release gate; a local model's fenced-file reply is parsed. The refactoring measures count only changes that went through the path and were decided by a person (governance coverage), report accepted, rejected and refused proposals, and count security findings fixed by accepted proposals. Also: screening and redaction, model approval, the card-checksum check, and the code-review rule | 13 |
| C. Governed workflow automation | Lifecycle automation, workforce efficiency | C1 Governed Workflow Templates | 4 of 4, plus 1 CLI check | The bundled template is valid against the role model; malformed definitions are rejected; routing, separation of duties, document generation and per-step audit events work; the status report shows each request's step, the role it waits on and for how long, and the hand-offs the engine routed | 7, 11, 12 |
| D. Legacy modernization | Software reliability, institutional security | D1 Legacy Modernization Playbook | 9 of 9 | Duplicate legacy accounts are proposed for merging by a stable person key, with no automatic grants; ambiguous identities are rejected; the inventories count applications with their own permission logic and legacy dependencies; the vulnerability backlog is counted from a dependency-scan report (open, fixable, no fix); an approved merge batch links accounts and grants only confirmed roles, reports conflicts (account linked to someone else, person missing or inactive, role not in the plan), is refused without an authorized person's approval, leaves the database unchanged if validation fails, and can be rolled back to the earlier state | 1, 8, 10 |
| Supporting | Software reliability | Operations triage (`ops.py`) | 3 of 3, plus 1 CLI check | Incidents are routed deterministically; log lines become incidents ordered by severity and routed to an owning queue; protected data and secrets are redacted before a summary is written; summaries are shortened; every incident is left for human review and nothing is remediated automatically | - (groundwork for later-year incident targets) |

## What the tests do and do not show

- They show that each Years 1-2 deliverable's mechanism **works as specified on synthetic data**, and they are the
  checks a pilot runs before adoption.
- They do **not** show adoption, production performance, security certification or regulatory compliance, and
  they are not results from any institution. A pilot measures the targets (`docs/DELIVERABLES.md`) against its
  own baseline.
- No test input is real data.
