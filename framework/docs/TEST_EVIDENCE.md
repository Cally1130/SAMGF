# Test evidence: how the tests connect to the deliverables and the framework's goal

The recorded run is in `framework/test-results/`:
- `test-results.json`: one entry per test (deliverable, outcome, duration), the CLI checks and the run environment;
- `test-results.txt`: the verbose unittest log and CLI output.

Re-create them from the `framework/` folder with `python scripts/record_test_results.py`. Every test uses synthetic data only.

## Recorded run

| Item | Result |
|---|---|
| Run at (UTC) | 2026-12-07 |
| Framework version | 0.2.0, on uncommitted changes to commit 1a5f162 |
| Python | 3.11.6 |
| Unit tests | **48 run, 48 passed**, 0 failed, 0 errors, 0 skipped |
| CLI deliverable checks | **4 of 4 passed** (A1 policy tests, A1 policy validation, B1 release gate, C1 template) |

## From goal to deliverable to test

The framework's goal: *a secure, AI-assisted digital modernization and governance framework that strengthens
software reliability, institutional security, lifecycle automation, and workforce efficiency across U.S. healthcare
and public-serving organizations.* It is organized in initiatives A-E. The Years 1-2 deliverables below belong to
initiatives A-D. Initiative E (reference architecture and benchmarking) comes in Years 3-5 and has no tests yet.

| Initiative | Goal it serves | Deliverable | Tests passed | What the tests show | Years 1-2 targets it measures |
|---|---|---|---|---|---|
| A. Role, access and audit intelligence | Institutional security | A1 Role and Permission Reference Model | 22 of 22, plus 2 CLI checks | One versioned policy decides access everywhere: deny by default; department and tenant scope comes from the stored record; inactive, revoked and missing-role users are denied; data-level ceilings; inheritance and explicit deny; delegated administration limited and audited; AI agents act only on behalf of a verified user and never beyond that user's access; invalid policies (cycles, unknown roles, agents without delegation) are rejected; lifecycle updates come only from trusted, ordered, non-future events | 1, 2, 6 |
| A | Institutional security | A2 Audit Traceability Schema | 7 of 7 | Allowed and denied actions are both logged; events match the schema; changing or deleting an event breaks the hash chain and is detected; allowed AI-agent events must name the delegating user; module coverage is computed | 9 |
| A | Institutional security | A3 Access Anomaly Rules Pack | 1 of 1 | The rules find the injected over-permissioned and dormant accounts in A2 data | 2 |
| B. AI-assisted software lifecycle | Software reliability | B1 Governance-Aware CI/CD Templates | 5 of 5, plus 1 CLI check | A release is blocked without approval and scan evidence, with critical findings, on self-approval, when the artifact digest does not match the file, or when access-control code changes without security approval; a complete manifest passes | 3, 4 |
| B | Software reliability | B2 Release Traceability and Drift Monitoring | 1 of 1 | Configuration drift between releases is detected; a rebuild is verified against the recorded configuration and digest | 4, 5 |
| B | Security in AI-assisted work | B3 Governed AI-Assisted Development | 5 of 5 | Protected identifiers and secrets are found and redacted before a prompt is sent; a model is refused data above its approved level; AI-assisted changes need an independent human reviewer; numbers that fail the card checksum are not flagged; the code-review rule flags an endpoint that authenticates but does not authorize | (no numeric Years 1-2 target) |
| C. Governed workflow automation | Lifecycle automation, workforce efficiency | C1 Governed Workflow Templates | 3 of 3, plus 1 CLI check | The bundled template is valid against the role model; malformed definitions are rejected; routing, separation of duties, document generation and per-step audit events work | 7 |
| D. Legacy modernization | Software reliability, institutional security | D1 Legacy Modernization Playbook | 3 of 3 | Duplicate legacy accounts are proposed for merging by a stable person key, with no automatic grants; ambiguous identities are rejected; the inventories count applications with their own permission logic and legacy dependencies | 1, 8 |
| Supporting | Software reliability | Operations triage (`ops.py`) | 1 of 1 | Incidents are routed deterministically | - |

## What the tests do and do not show

- They show that each Years 1-2 deliverable's mechanism **works as specified on synthetic data**, and they are the
  checks a pilot runs before adoption.
- They do **not** show adoption, production performance, security certification or regulatory compliance, and
  they are not results from any institution. A pilot measures the targets (`docs/DELIVERABLES.md`) against its
  own baseline.
- No test input is real data.
