# Research mapping: Exhibits 9–12

These are **methodological inspirations**, not replications of original paper algorithms or claims of experimental validation.

| Exhibit | Research theme | SAMGF component | Evidence and limitation |
|---|---|---|---|
| 9 — Hybrid LLM/CodeBERT code completion | Context-aware code understanding + generated development assistance | `analysis.py`, `examples/vulnerable_endpoint.py` | Offline heuristic highlights authentication without department authorization. No CodeBERT/LLM training, inference or code completion. A human reviewer decides if a finding is real. |
| 10 — SmartMLOps Studio | AI-assisted software development under reproducible lifecycle and monitoring controls | `release.py`, CI workflow, automated tests | Requires tests, static analysis, security scan evidence, human approval. Not a deployed MLOps IDE, and scanner status is a supplied flag, not an executed scan. |
| 11 — Modular low-code AI platform | Layering, modular integration, reusable workflow architecture | Protocol-based adapters, separate policy/service/storage/audit/lifecycle modules | Applies modular architectural principles to identity governance; no visual low-code authoring or hardware/AI defect detection. |
| 12 — Multi-agent intelligent IT operations | Contextual diagnosis, operational triage, reliable monitoring | `ops.py` (`triage_log`, `incident_report`, `samgf triage`) | Rule-based incident triage for a human operator: protected data and secrets are redacted before a summary is written, summaries are shortened, incidents are ordered by severity and routed to an owning queue, and each needs human review. No agents, dynamic task scheduling, learned context compression, memory or automatic remediation. |

## Evidence distinction

A public commit timestamp shows that the repository content existed by that date. It does not show that the content
existed at any earlier date, that anyone has adopted or used it, that it complies with any institution's policy or
any regulation, or that it has produced operational outcomes. Demonstrations and evaluation results are recorded as
they actually occur, with the date of each run (see `docs/TEST_EVIDENCE.md`).

## Scope

SAMGF is designed for institution-neutral identifiers, role sources and data access policies. An adaptation to any single institution is one possible use; it is not the framework itself. Claims of broad adoption require third-party evaluation, rather than extrapolation from a single project.
