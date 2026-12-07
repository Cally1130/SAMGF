# Architecture

1. **Identity trust boundary:** External verified SSO/identity claims are translated to a canonical `Principal`; the demo's synthetic adapter is not a real authenticator.
2. **Persistent identity:** A `people` row represents a stable person; an arbitrary number of department-scoped roles can be attached. A person can work in multiple departments without becoming multiple people.
3. **Authorization:** The service fetches record metadata first, determines its true department and organization, checks person activity and scoped roles, then returns only DTO-allowed fields. No client-supplied department may override the record's owner department.
4. **Auditing:** Every service read/write decision records actor, action, organization, department, resource identifier, decision, reason and policy version. An external append-only system is required for production.
5. **Lifecycle:** Approved events synchronize active identity status. Events are idempotent by `event_id`; older or same-day conflicting events fail closed, while trusted authoritative reconciliation and delivery still need hardening before production.
6. **Legacy modernization:** `plan_merges` returns a non-mutating proposal for grouping old records by trusted canonical person ID. Existing roles are not granted automatically.
7. **Delivery:** CI unit tests, release check evidence contract, and security review guide modernization without coupling a particular vendor.
