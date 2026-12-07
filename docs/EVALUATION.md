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
