# Years 1-2 deliverables: what is implemented

The roadmap names nine deliverables (A1-E1). This repository implements the ones
scheduled for Years 1-2, plus the tooling for D1 (Years 2-3). E1, the reference
architecture and benchmarking toolkit, is scheduled for Years 3-5 and is not here.

| ID | Deliverable | Release | Where it is | How to check it |
|---|---|---|---|---|
| A1 | Institutional Role and Permission Reference Model | Year 1 | `src/crgf/rolemodel.py`, `src/crgf/policies/reference-policy.json`, `src/crgf/policy.py`, `docs/A1_ROLE_MODEL_SPEC.md` | `crgf policy validate`, `crgf policy test` |
| A2 | Audit Traceability Schema and logging library | Year 1 | `src/crgf/audit.py`, `src/crgf/schemas/audit-event.schema.json`, `docs/A2_AUDIT_SCHEMA.md` | tests `A2Audit` |
| A3 | Access Anomaly Rules Pack | Year 2 | `src/crgf/anomaly.py` | tests `A3Anomalies` |
| B1 | Governance-Aware CI/CD Templates | Year 1 | `templates/ci/governed-release.github-actions.yml`, `src/crgf/release.py`, `examples/release-manifest.json` | `crgf gate examples/release-manifest.json` |
| B2 | Release Traceability and Drift Monitoring Module | Year 2 | `src/crgf/drift.py` | tests `B2Drift` |
| B3 | Guidelines for Governed AI-Assisted Development | Year 1-2 | `docs/B3_GOVERNED_AI_DEVELOPMENT.md`, `src/crgf/aigov.py` | `crgf screen <file>` |
| C1 | Governed Workflow Templates | Year 2 | `src/crgf/workflow.py`, `src/crgf/workflows/document-approval.json` | `crgf workflow` |
| D1 | Legacy Modernization Playbook | Year 2-3 | `docs/D1_LEGACY_MODERNIZATION_PLAYBOOK.md`, `src/crgf/inventory.py`, `src/crgf/migration.py` | `crgf inventory <path>` |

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
