# Central Role Governance Framework (CRGF)

A **portable, independent reference framework** for institutional Central Role Management (CRM): stable identity, hierarchical organization/department memberships, backend authorization, account lifecycle synchronization, legacy account consolidation, audit traceability, and controlled releases.

**Research demonstration, not production IAM software.** CRGF is newly authored, uses synthetic data, and contains **no UC Davis code, infrastructure connection, credentials, internal documents, employee information, or source models**. CRM here means **Central Role Management**, not customer relationship management.

## Quick start (Python 3.10+, no third-party runtime packages)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
crgf demo
crgf scan examples/vulnerable_endpoint.py
python -m unittest discover -s tests -v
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

## What is runnable

- `src/crgf/models.py`: portable identity/access contracts
- `src/crgf/policy.py`: role and department-scoped decision engine
- `src/crgf/service.py`: guarded record access and DTO allowlisting
- `src/crgf/storage.py`: reference persistence in SQLite
- `src/crgf/migration.py`: duplicate account merge preflight
- `src/crgf/lifecycle.py`: trusted and idempotent identity status updates
- `src/crgf/audit.py`: decision trace and audit coverage assessment
- `src/crgf/adapters.py`: institution-independent adapter interfaces
- `src/crgf/analysis.py`: offline code review rule (auth vs authorization)
- `src/crgf/release.py`: release-evidence checks
- `src/crgf/ops.py`: deterministic incident triage
- `.github/workflows/ci.yml`: automated unit test execution

## Adapting to a different institution

1. Define the **trusted identity source** (OIDC/SSO/employee directory) and canonical person identifier; validate signed tokens externally.
2. Map organization / department units and approved role names to service permissions.
3. Implement a trusted role-source and lifecycle-events adapter, reconcile orphaned or duplicated legacy accounts, and require migration approval.
4. Ensure every backend endpoint uses server-side record-derived scope and the policy decision, including writes, searches, and exports.
5. Send decisions to an institution-approved immutable audit service; define coverage/retention/access policy.
6. Integrate institution-approved security scanning and CI/CD gates; monitor denial rates and synchronization failures.
7. Complete independent security review, threat modeling, performance tests, and institution-specific privacy/compliance assessments before any deployment.

## Relationship to the user's research and modernization experience

[Research mapping](docs/RESEARCH_MAPPING.md) explains the **conceptual** links to Exhibits 9–12. The [UC Davis case-study mapping](docs/UC_DAVIS_ALIGNMENT.md) illustrates the reported design: Kerberos-based duplicate account consolidation, active institutional identity, department child memberships, CRM-based two-layer access control, backend department checks, AuditLog and secure lifecycle practices. The code **does not integrate with or reproduce** those university systems.

## Governance and limitations

- This does **not** implement CodeBERT, a hosted LLM, SmartMLOps Studio, an AI-based low-code builder, or multi-agent AOI.
- The code analyzer is a deterministic teaching heuristic, **not a vulnerability detector capable of proving security**.
- SQLite audit records are mutable by a database administrator; this is **not tamper-evident or compliant audit storage**.
- No HTTP authentication, verified SSO token middleware, identity proofing, tenant admin delegation, privileged approval workflow, replay protection, concurrency control, or commercial scanner integration is included.
- `Principal` values are trusted **only after verified authentication by an external adapter**; clients must never construct arbitrary principals.
- Release checks validate supplied evidence flags, **not** a genuine Veracode or Jenkins execution.
- This repository represents a new independent prototype; it is not proof of a completed pre-filing implementation, institutional adoption, or regulatory compliance.

See [architecture](docs/ARCHITECTURE.md), [security considerations](docs/SECURITY.md), [evaluation protocol](docs/EVALUATION.md), and [development roadmap](docs/ROADMAP.md).

## License
MIT. Source and examples newly generated for a public, synthetic reference implementation.
