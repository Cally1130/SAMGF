# Years 1-2 deliverables: what is implemented

The roadmap names nine deliverables (A1-E1). This repository implements the ones
scheduled for Years 1-2, plus the tooling for D1 (Years 2-3). E1, the reference
architecture and benchmarking toolkit, is scheduled for Years 3-5 and is not here.

| ID | Deliverable | Release | Where it is | How to check it |
|---|---|---|---|---|
| A1 | Institutional Role and Permission Reference Model, including field-level access (only the fields a role needs) | Year 1 | `src/samgf/rolemodel.py`, `src/samgf/policies/reference-policy.json`, `src/samgf/policy.py`, `src/samgf/service.py`, `docs/A1_ROLE_MODEL_SPEC.md` | `samgf policy validate`, `samgf policy test` |
| A2 | Audit Traceability Schema and logging library | Year 1 | `src/samgf/audit.py`, `src/samgf/schemas/audit-event.schema.json`, `docs/A2_AUDIT_SCHEMA.md` | tests `A2Audit` |
| A3 | Access Anomaly Rules Pack | Year 2 | `src/samgf/anomaly.py` | tests `A3Anomalies` |
| B1 | Governance-Aware CI/CD Templates | Year 1 | `templates/ci/governed-release.github-actions.yml`, `src/samgf/release.py`, `examples/release-manifest.json` | `samgf gate examples/release-manifest.json` |
| B2 | Release Traceability and Drift Monitoring Module | Year 2 | `src/samgf/drift.py` | tests `B2Drift` |
| B3 | Guidelines and Tooling for Governed AI-Assisted Development, including the governed AI-assisted refactoring tools of the Years 1-2 milestone | Year 1-2 | `docs/B3_GOVERNED_AI_DEVELOPMENT.md`, `src/samgf/aigov.py`, `src/samgf/aireview.py` (including `refactoring_metrics`) | `samgf screen <file>`, `samgf ai-review <files> --change <ticket>`, `samgf ai-refactor <files> --change <ticket>` |
| C1 | Governed Workflow Templates | Year 2 | `src/samgf/workflow.py` (including `visibility_report`), `src/samgf/workflows/document-approval.json` | `samgf workflow` |
| D1 | Legacy Modernization Playbook | Year 2-3 | `docs/D1_LEGACY_MODERNIZATION_PLAYBOOK.md`, `src/samgf/inventory.py`, `src/samgf/migration.py` (merge plan and approved `MergeExecutor`) | `samgf inventory <path>`, `samgf vulns <pip-audit report>` |

## Years 1-2 targets and how each is measured

| # | Target | Deliverables | Metric (before vs. after adoption) |
|---|---|---|---|
| 1 | 15-25% reduction in duplicated permission logic | A1, D1 | applications with their own role checks (`inventory.scan_permission_logic`) |
| 2 | 10-20% reduction in access misconfiguration incidents | A1, A3 | misconfigurations found per access review (`anomaly.run_rules`) |
| 3 | 20-30% reduction in manual deployment steps | B1 | manual steps in the release procedure |
| 4 | 10-20% decrease in rollbacks caused by configuration errors | B1, B2 | rollbacks attributed to configuration errors (`drift.detect_drift` before deployment) |
| 5 | ~20% improvement in release reproducibility | B2 | releases rebuildable identically (`drift.verify_reproducible`) |
| 6 | 15-25% reduction in minor IT support tickets | A1 | access changes handled by delegated administration (`service.grant_role`) |
| 7 | 10-20% decrease in approval workflow processing time | C1 | hours from request to final approval (`WorkflowEngine.cycle_time_hours`) |
| 8 | 20-30% reduction in legacy dependency footprint | D1 | legacy or unsupported dependencies (`inventory.dependency_footprint`) |
| 9 | Full audit traceability coverage for integrated modules | A2 | share of integrated modules emitting A2 events (`AuditTrail.module_coverage`) |
| 10 | Measurable decrease in known vulnerability backlog | D1, B1 | known unresolved vulnerabilities in each application's dependencies, read from the dependency-scan report the B1 pipeline produces (`inventory.vulnerability_backlog`) |
| 11 | Improved workflow visibility | C1 | share of requests whose current step, waiting party and waiting time can be looked up (`WorkflowEngine.visibility_report`) |
| 12 | Reduced manual coordination among departments | C1 | hand-offs per request that need a person to forward the request (`WorkflowEngine.visibility_report`) |
| 13 | Governed AI-assisted refactoring (milestone: "embed LLM-assisted refactoring tools across selected production-facing development workflows") | B3, A2, B1 | (a) governance coverage: share of AI-assisted code changes in the selected workflows that went through the governed path and were accepted or rejected by a person, read from the audit trail; (b) effect: security findings of the review rule before and after accepted proposals. Also reported, for information: proposals accepted, rejected and refused by the path (`aireview.refactoring_metrics`) |

Targets 1-9 carry the numeric ranges the roadmap sets. Targets 10-12 are Years 1-2 metrics the roadmap states
without a number ("measurable decrease", "improved", "reduced"). Target 13 measures a Years 1-2 milestone for which
the roadmap sets no metric. Targets 10-13 are measured the same way, before and after adoption, and reported as a
change rather than against a range.

## AI-assisted refactoring (Years 1-2 milestone, counted under B3)
The roadmap's Years 1-2 milestone "embed LLM-assisted refactoring tools across selected production-facing
development workflows" (Automated Lifecycle Management row) is delivered as part of B3, the area the roadmap lists
as "human-reviewed AI-assisted code and deployment support". The tooling is the governed refactoring path in
`src/samgf/aireview.py` (`propose_refactor`, `decide`): a model proposes changed code from redacted input, the
proposal is checked and audited, and a person with the developer role accepts or rejects it. It is measured by
target 13 (`refactoring_metrics`). Embedding it in production workflows is a step for the pilot institution, which
records its own baseline: the AI-assisted changes made before adoption and whether any were screened, audited or
decided by a person.
