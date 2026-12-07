# B3. Guidelines for Governed AI-Assisted Development

These guidelines cover AI coding assistants and AI code-review tools used on institutional applications
that hold protected data. Tooling: `src/crgf/aigov.py` (`crgf screen`), and the B1 release gate.

## Rules
1. **Advisory only.** AI suggestions and review comments are advice. A human approves every merge, and
   the approver is not the change's author. The B1 gate blocks an AI-assisted release without such a review.
2. **Approved models only, by data level.** Each model is registered with the highest data level it is
   approved to receive (for example: a locally hosted model up to level 3; a public service at level 1 only).
   `ModelRegistry.authorize` refuses anything above that level or any unregistered model.
3. **Keep protected data out of prompts.** Prompts and code context are screened before they are sent;
   detected values are redacted (`prepare_prompt`). Never paste production records, extracts or logs into
   an AI tool. Use synthetic data for examples and tests.
4. **No secrets in context.** Credentials, keys and tokens are detected and redacted; secret scanning also
   runs in the pipeline (B1).
5. **AI tools as identities.** An AI agent that touches application data runs under its own scoped identity,
   on behalf of a verified user, never beyond that user's access (A1), and its actions are audited (A2).
6. **Access-control and audit code get extra review.** Changes under the protected paths need a security
   approval whether or not AI was involved (B1).
7. **Record AI use.** Mark AI-assisted changes in the pull request or release manifest (`ai_assisted: true`).

## What the screening detects
Social Security numbers, e-mail addresses, U.S. phone numbers, labeled record numbers (MRN, student ID,
employee ID), labeled dates of birth, card numbers (Luhn-checked), AWS access keys, private-key blocks and
credential assignments. These are pattern checks: they reduce exposure but do not guarantee it. Institutions
should add detectors for their own identifier formats.

## Checklist for a team adopting these guidelines
- [ ] Register approved models and their data levels.
- [ ] Add institution-specific identifier patterns to the detectors.
- [ ] Turn on the B1 gate's AI-review check (`ai_assisted` in the manifest).
- [ ] Give each AI agent its own identity in the A1 policy, with `requires_delegation`.
- [ ] Train developers on rules 1-7; review exceptions monthly from the A2 audit data.
