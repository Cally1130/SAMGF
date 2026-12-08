# Security and privacy controls — limits

**Do not deploy SAMGF as an authentication or authorization service without substantial hardening and review.** The in-memory and SQLite examples use no network access, real patient/employee records, or secrets.

- Trusted identity provider verifies signatures, audience, issuer, expiry, and account status. Never trust a `person_key` supplied in request JSON.
- Trusted policy data is required: department memberships must be approved, time-bound, and least-privilege. Admin actions require separate authorization, separation of duties and audit.
- Read, write, bulk search, exports and analytics require consistent record-derived scope and negative tests. The code implements only one-record read/write examples.
- Store audit events in tamper-resistant managed infrastructure. Protect identifiers; establish retention and administrator access policies. Avoid raw payloads, IP addresses and sensitive clinical details by default.
- Merging legacy accounts must reconcile deactivated identities and role conflicts, verify canonical mappings, use rollback, obtain approval and preserve a record of decisions. `MergeExecutor` implements these on the reference schema (approval, conflict reporting, all-or-nothing batches, recorded steps, rollback, validation); concurrent changes made between execution and rollback are overwritten by the rollback and need an institution-specific procedure.
- The bootstrap methods (`GovernanceService.BOOTSTRAP_ONLY`) have no caller check and must stay out of any user-facing or API surface. Service accounts must declare narrow scopes.
- Never automatically execute AI-generated code changes or accept heuristic findings as validated vulnerabilities. Keep protected source code and institutional data out of unapproved AI services.
- `AccountLifecycle.apply` rejects events older than or equal to the last applied effective date for the person (except exact event replay), but production still needs authoritative sequence reconciliation, source signatures and reliable event delivery. The sample also lacks cryptographically verified event origins and enrollment proofing.
- Account deletion, record retention, incident response, observability, rate limits, concurrency, authorization performance and secure configuration must be designed for each target institution.
- Source contains no verified compliance claim. An institution's policies and applicable laws must be assessed by its authorized security/legal teams.
