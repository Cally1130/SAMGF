# UC Davis project alignment — public, abstract design only

The examples below are based on the project description supplied by the developer. **No internal application source, policy document, data model, technical secrets or confidential institutional requirements were used.** Do not treat this mapping as endorsement by the institution.

| Reported institutional behavior | Portable CRGF abstraction |
|---|---|
| Unique Kerberos ID used to merge duplicate person accounts | `external_person_key` in `LegacyAccount`, grouped by `plan_merges()`; requires trusted mapping and human approval |
| One persistent person account with department-specific child accounts | `people` and `memberships` tables; per-department roles |
| Two-layer Central Role Management: organizational active status + application role | `Principal.active`/`people.active` and `PolicyEngine` permission checks |
| Spring backend rejects requests to data in a non-authorized department | `GovernanceService.get_record()` obtains department from saved record and denies mismatched requests |
| HR separation triggers status deactivation, return triggers reactivation | `AccountLifecycle.apply()` with trusted dated events; production synchronization remains an adapter responsibility |
| Actions sent to existing AuditLog service | Structured `AuditTrail`; replace with permitted organizational adapter for real deployment |
| Angular/Spring modular modernization and DTO API boundaries | Dedicated service and response DTO allowlist; implementation here is Python, not Angular/Spring |
| Jenkins pipelines and pre-release Veracode scans | Generic release-evidence gates; no actual Jenkins or Veracode integration |
| AI-supported identification of missing backend authorization | `review_source()` illustrates a static class of missing department checks; not a reenactment of an internal finding |

**Institution regulations:** The mapping does not assert any specific UC Davis regulation, policy number, security certification, HIPAA applicability, or permission to publish university materials. Each adopting institution must supply and validate its own rules and approved integrations.
