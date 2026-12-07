# Research mapping: Exhibits 9–12

These are **methodological inspirations**, not replications of original paper algorithms or claims of experimental validation.

| Exhibit | Research theme | CRGF component | Evidence and limitation |
|---|---|---|---|
| 9 — Hybrid LLM/CodeBERT code completion | Context-aware code understanding + generated development assistance | `analysis.py`, `examples/vulnerable_endpoint.py` | Offline heuristic highlights authentication without department authorization. No CodeBERT/LLM training, inference or code completion. A human reviewer decides if a finding is real. |
| 10 — SmartMLOps Studio | AI-assisted software development under reproducible lifecycle and monitoring controls | `release.py`, CI workflow, automated tests | Requires tests, static analysis, security scan evidence, human approval. Not a deployed MLOps IDE, and scanner status is a supplied flag, not an executed scan. |
| 11 — Modular low-code AI platform | Layering, modular integration, reusable workflow architecture | Protocol-based adapters, separate policy/service/storage/audit/lifecycle modules | Applies modular architectural principles to identity governance; no visual low-code authoring or hardware/AI defect detection. |
| 12 — Multi-agent intelligent IT operations | Contextual diagnosis, operational triage, reliable monitoring | `ops.py`, access/audit exceptions | Simple deterministic incident routing; no agents, dynamic task scheduling, compression, memory or automatic remediation. |

## Independent endeavor vs employment

CRGF is designed for non-UC-specific identifiers, role sources, and data access policy. The UC Davis case illustrates a possible institutional adaptation; it is not the framework itself. Claims of broad adoption require third-party evaluation, rather than extrapolation from a single project.
