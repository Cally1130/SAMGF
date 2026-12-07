# Reproducible evaluation protocol

Run `python -m unittest discover -s tests -v` and `crgf demo`.

Test objectives:

1. Authenticated users can read only records in approved departments within the approved organization.
2. Inactive users, absent memberships, revoked roles and cross-organization requests fail closed.
3. Every allowed or rejected read/write creates a structured decision audit event.
4. Duplicate-person migration produces exactly one proposed canonical identity with distinct departmental memberships, without automatically granting roles.
5. Trusted status changes deactivate access; untrusted or not-yet-effective changes do not.
6. Code review flags the synthetic authentication-without-authorization example, and release evidence gates are fail-closed.

**Future measurable experiments:** create synthetic data with 10, 100, 1,000 departments and record authorization latency; test policy version changes, identity revocation propagation, coverage completeness, race conditions, audit availability, false-positive/negative review rates, and comparison with alternative role-management approaches. Pre-register definitions and publish reproducible aggregate outputs only.

## Years 1-2 deliverables (v0.2.0)

7. Policy files validate, and the policy's own test cases pass (`crgf policy test`); AI agents never exceed the delegating user or their own data level.
8. Every A2 event validates against the schema; the hash chain detects modified or deleted events.
9. The A3 rules find injected over-permissioning, dormant accounts, failed sign-in bursts, cross-department probing and unusual volume, and report dormant accounts once.
10. The B1 gate fails closed on missing evidence, critical findings, self-approval, unapproved protected-path changes and unreviewed AI-assisted changes.
11. B2 detects added, removed and changed settings, and confirms reproducibility only when both configuration hash and artifact digest match.
12. C1 rejects invalid definitions, enforces separation of duties, and audits every step.
