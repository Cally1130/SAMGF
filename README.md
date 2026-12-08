# Secure AI-Assisted Modernization and Governance Framework (SAMGF)

A reference framework for secure, AI-assisted digital modernization and governance of the institutional software
used by healthcare and public-serving organizations: role and access governance with audit traceability, governed
release automation and AI-assisted development, governed workflows, and legacy modernization.

This repository has two separate parts:

| Folder | What it is | Depends on |
|---|---|---|
| [`framework/`](framework/README.md) | The framework: the installable `samgf` package (Years 1-2 deliverables A1-D1), its tests, specifications, CI templates and recorded test results | Python standard library only |
| [`showcase/`](showcase/README.md) | A demonstration that applies the framework to a **synthetic dental clinic** and measures each Years 1-2 target before and after adoption, with a PDF report | the `samgf` package, and reportlab for the PDF |

The framework does not import, reference or depend on the showcase. The showcase uses only the framework's public
package, the way an adopting organization would

## What the framework does

SAMGF governs who can do what in an organization's custom applications, and how those applications are changed and released. Applications use one central policy for access decisions instead of each building its own role checks. Every decision is logged in one standard, tamper-evident audit format, and every release has to pass the ssame evidence-based gate.

| Area | What it does | Deliverable |
|---|---|---|
| **Access decisions** | Decides every request against one versioned policy file (roles, permissions, data levels 1-4, separation of duties). Denies by default; takes department and data level from the stored record, never from the request; denies inactive, revoked or out-of-scope users. Lets an application's administrator grant a limited set of roles in their own department, with each grant audited. Limits AI tools and service accounts to declared permissions, and an AI agent to the access of the person it acts for. Returns only the fields of a record that the person's role needs, and records which fields were released. Service accounts act only inside their declared organization and departments, and people and roles change only through authorized, audited provisioning. | A1 |
| **Audit trail** | Writes every allowed and denied action as a standard event (who, what, when, where, outcome, data level, policy version). Chains events by hash so a changed or deleted event is detected, and reports which modules are covered. | A2 |
| **Access anomalies** | Scans the audit trail for over-permissioned accounts, dormant accounts, bursts of failed sign-ins, cross-department probing and unusual volume, for a person to review. | A3 |
| **Release gate** | Approves a release only with evidence of passing tests, scans with no critical findings, an SBOM, a signed artifact whose digest matches, a change ticket, and an approver who is not the author. Requires security approval for changes to access-control code, and an independent human review for AI-assisted changes, using the AI use recorded in the audit trail rather than the author's word. Includes a CI pipeline template. | B1 |
| **Release traceability and drift** | Records each release's configuration and artifact digest, detects configuration drift before deployment, and checks that a release can be rebuilt exactly. | B2 |
| **Governed AI-assisted development** | Sends every AI code-review request through one governed path: the AI agent acts only for a verified developer and within that developer's scope; the model must be approved for the code's data level; protected identifiers and secrets are redacted before any code leaves; each request is written to the audit trail (without the code); suggestions are advisory only. Recorded AI use is passed to the release gate, which then requires an independent human review. The same path handles AI-proposed refactorings: the model proposes changed code from redacted input, the proposal is checked and held, and a developer accepts or rejects it; the framework never writes code itself. It measures how much AI-assisted work went through this path and how many security findings accepted proposals fixed. Connects to an approved local model, or runs a built-in offline reviewer that contains no AI. | B3 |
| **Workflows** | Runs approval workflows from a declarative definition: routing rules, review and approval steps, separation of duties, generated approval records, and an audit event for every step. Definitions are checked against the policy before use. Reports where every request is, whom it waits on and for how long. | C1 |
| **Legacy modernization** | Finds applications that still have their own permission logic, counts legacy or unsupported dependencies, counts the known vulnerability backlog from dependency-scan reports, proposes merges of duplicate legacy accounts for a person to approve, and carries out an approved merge all or nothing, reporting conflicts, granting only confirmed roles, and allowing rollback. Includes a step-by-step playbook. | D1 |
| **Operations triage** | Turns log lines into incidents for a person: removes protected data and secrets before writing a short summary, orders incidents by severity, routes each to an owning team, and never fixes anything automatically. | supporting |
| **Account lifecycle** | Applies account activation and deactivation only from a trusted source, in date order, never ahead of time. | A1 |

The framework is a reference implementation: it uses synthetic data, SQLite storage and a command line (`samgf`), and it connects to real identity providers, scanners and audit stores only through adapters an organization writes.
Details: [framework/README.md](framework/README.md) and [framework/docs/DELIVERABLES.md](framework/docs/DELIVERABLES.md).

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e framework -e showcase

# framework
cd framework && python -m unittest discover -s tests -v && python scripts/record_test_results.py && cd ..

# showcase -> showcase/output/Years1-2_Showcase_Report.pdf
samgf-showcase --out showcase/output
```

## License
MIT. See [LICENSE](LICENSE).
