# Secure AI-Assisted Modernization and Governance Framework (SAMGF)

A **portable, independent reference framework** for secure, AI-assisted digital modernization and governance of the institutional software used by healthcare and public-serving organizations. It covers role and access governance with audit traceability (A1-A3), governance-aware release automation and governed AI-assisted development (B1-B3), governed workflow automation (C1) and legacy modernization (D1), with the aim of strengthening software reliability, institutional security, lifecycle automation and workforce efficiency.

**Research demonstration, not production software.** SAMGF is newly authored, uses synthetic data, and contains **no code, infrastructure connections, credentials, internal documents, employee information or source models from any institution**. Its role and permission layer (A1) is a central role management model: stable identity, organization and department memberships, backend authorization and account lifecycle synchronization.

## Quick start (Python 3.10+, no third-party runtime packages)

From this `framework/` folder:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
samgf demo
samgf scan examples/vulnerable_endpoint.py
python -m unittest discover -s tests -v
samgf policy test                       # A1 policy-as-code tests
samgf gate examples/release-manifest.json   # B1 release gate
samgf workflow                          # C1 template validation
samgf ai-review examples/vulnerable_endpoint.py --change CHG-2041   # B3 governed AI review (no AI service by default)
samgf ai-refactor examples/vulnerable_endpoint.py --change CHG-2041 # B3 AI-proposed refactoring; prints the diff only
samgf triage examples/operations.log     # operations: redacted, severity-ordered incident summaries
python scripts/record_test_results.py  # record the test run in test-results/ (see docs/TEST_EVIDENCE.md)
```

The demonstration creates two fictitious institutions/departments and proves an authenticated user with a role in one department cannot access another department's record without the matching department role. It emits audit entries for both allowed and denied requests, suggests a **human-approved** legacy merge by unique person key, flags an example missing-authorization pattern, and blocks a release when human approval is absent.

## The core governance model

```text
Trusted institutional identity provider / SSO
        | verified person_key, active status
        v
  Centralized person identity   <---- approved HR lifecycle events
        |
        +---- organization/department membership ---- role permissions
        |                                             |
        +---- persistent identity                backend policy engine
                                                       |
Client request -> resource lookup -> verified scope -> DENY / ALLOW
                                                       |
                                                  audit trail

Release workflow -> tests -> security scan evidence -> human approval
```

An organization's adapters map its real IAM/SSO and policy terminology to neutral `person_key`, `organization`, `department`, `role` and `action`. **The stored resource's organization and department, not client-supplied values, determine its true scope.** The policy engine uses a deny-by-default permission map. Account lifecycle updates must originate from a trusted adapter. Old duplicate accounts are **proposed for merging by the same stable external person key**, but legacy permission assignments are never auto-approved.

## Years 1-2 deliverables

| ID | Deliverable | Main files |
|---|---|---|
| A1 | Institutional Role and Permission Reference Model | `rolemodel.py`, `policies/reference-policy.json`, `policy.py` ([spec](docs/A1_ROLE_MODEL_SPEC.md)) |
| A2 | Audit Traceability Schema and logging library | `audit.py`, `schemas/audit-event.schema.json` ([schema](docs/A2_AUDIT_SCHEMA.md)) |
| A3 | Access Anomaly Rules Pack | `anomaly.py` |
| B1 | Governance-Aware CI/CD Templates | `templates/ci/governed-release.github-actions.yml`, `release.py` |
| B2 | Release Traceability and Drift Monitoring | `drift.py` |
| B3 | Guidelines for Governed AI-Assisted Development | [guidelines](docs/B3_GOVERNED_AI_DEVELOPMENT.md), `aigov.py`, `aireview.py` |
| C1 | Governed Workflow Templates | `workflow.py`, `workflows/document-approval.json` |
| D1 | Legacy Modernization Playbook | [playbook](docs/D1_LEGACY_MODERNIZATION_PLAYBOOK.md), `inventory.py`, `migration.py` |

How each Years 1-2 target is measured: [docs/DELIVERABLES.md](docs/DELIVERABLES.md). How the tests map to the
deliverables, with the recorded run: [docs/TEST_EVIDENCE.md](docs/TEST_EVIDENCE.md).

## What is runnable

- `src/samgf/models.py`: portable identity/access contracts
- `src/samgf/policy.py`: role and department-scoped decision engine
- `src/samgf/service.py`: guarded record access with field-level minimum disclosure; governed, audited provisioning entry points; bootstrap-only setup methods
- `src/samgf/storage.py`: reference persistence in SQLite
- `src/samgf/migration.py`: duplicate-account merge plan and the approved `MergeExecutor` (conflict reconciliation, all-or-nothing batches, rollback, post-migration validation)
- `src/samgf/lifecycle.py`: trusted and idempotent identity status updates
- `src/samgf/audit.py`: A2 audit events, hash chain, schema validation, module coverage
- `src/samgf/rolemodel.py`: A1 policy loading, validation and policy tests
- `src/samgf/anomaly.py`: A3 anomaly rules and evaluation
- `src/samgf/drift.py`: B2 release ledger, drift detection, reproducibility check
- `src/samgf/aigov.py`: B3 prompt screening, model approval by data level, AI review rule
- `src/samgf/aireview.py`: B3 governed AI code review and AI-proposed refactoring (held for a person to accept), offline and local-model connectors, AI usage for the release gate, refactoring measures (`refactoring_metrics`, target 13)
- `src/samgf/workflow.py`: C1 workflow validation and engine, and a status report of where each request is and whom it waits on
- `src/samgf/inventory.py`: D1 permission-logic and dependency inventories, and the known vulnerability backlog from a dependency-scan report
- `src/samgf/adapters.py`: institution-independent adapter interfaces
- `src/samgf/analysis.py`: offline code review rule (auth vs authorization)
- `src/samgf/release.py`: release-evidence checks
- `src/samgf/ops.py`: operations triage: redacted, shortened, severity-ordered incident summaries routed to an owning queue, each left for human review (supporting module)
- `templates/ci/governed-release.github-actions.yml`: B1 pipeline template for adopting applications

## Adapting to a different institution

1. Define the **trusted identity source** (OIDC/SSO/employee directory) and canonical person identifier; validate signed tokens externally.
2. Map organization / department units and approved role names to service permissions.
3. Implement a trusted role-source and lifecycle-events adapter, reconcile orphaned or duplicated legacy accounts, and require migration approval.
4. Ensure every backend endpoint uses server-side record-derived scope and the policy decision, including writes, searches, and exports.
5. Send decisions to an institution-approved immutable audit service; define coverage/retention/access policy.
6. Integrate institution-approved security scanning and CI/CD gates; monitor denial rates and synchronization failures.
7. Complete independent security review, threat modeling, performance tests, and institution-specific privacy/compliance assessments before any deployment.

## Relationship to published research

[Research mapping](docs/RESEARCH_MAPPING.md) explains the **conceptual** links to Exhibits 9–12. The code **does not integrate with or reproduce** any institution's systems.

## Governance and limitations

- This does **not** implement CodeBERT, an AI model of its own, SmartMLOps Studio, an AI-based low-code builder, or multi-agent AOI. The governed AI review path connects to a model an organization has approved; by default it uses a deterministic offline reviewer that contains no AI.
- The code analyzer is a deterministic teaching heuristic, **not a vulnerability detector capable of proving security**.
- SQLite audit records are mutable by a database administrator. The A2 hash chain makes modification **detectable** (`verify_chain`), but this is **not tamper-proof or compliant audit storage**.
- No HTTP authentication, verified SSO token middleware, identity proofing, replay protection, concurrency control, or commercial scanner integration is included. Delegated administration is limited to the roles each policy lists in `may_grant`.
- `Principal` values are trusted **only after verified authentication by an external adapter**; clients must never construct arbitrary principals.
- The release gate evaluates the evidence a pipeline records (the B1 template runs the tools); it does **not** run scanners or verify signatures itself.
- This repository represents a new independent prototype; it is not proof of a completed pre-filing implementation, institutional adoption, or regulatory compliance.

See [architecture](docs/ARCHITECTURE.md), [security considerations](docs/SECURITY.md), [evaluation protocol](docs/EVALUATION.md), and [development roadmap](docs/ROADMAP.md).

## License
MIT. Source and examples newly generated for a public, synthetic reference implementation.
