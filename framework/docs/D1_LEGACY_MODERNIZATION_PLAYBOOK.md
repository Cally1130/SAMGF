# D1. Legacy Modernization Playbook

A step-by-step method for moving a legacy institutional application to modular services, while moving its
access logic into the central model (A1) and its logging into the standard audit format (A2), so that each
step measurably reduces duplicated security logic.

## Step 0. Measure the baseline
- Run `samgf inventory <source-root>` to list applications with their own permission checks (target 1).
- Run `inventory.dependency_footprint` against your lifecycle catalog to count legacy or unsupported
  dependencies (target 8).
- Record current A2 coverage: which modules emit standard audit events (target 9).
- Run the dependency scan (the B1 template's pip-audit job) and `samgf vulns <report>` to count the known
  vulnerability backlog (target 10).

## Step 1. Inventory identities and roles
- Export accounts and role assignments from the legacy application.
- Map each account to the institution's canonical person identifier; run `migration.plan_merges` to propose
  merges of duplicate accounts. **Merges are proposals; a person approves each one.** Legacy roles are never
  granted automatically.
- Execute the approved groups with `migration.MergeExecutor.execute` (approver holds `identity:migrate`). It
  reports conflicts instead of guessing (person missing from the trusted identity source or inactive, legacy
  account already linked to a different person, a confirmed role the plan did not propose), applies the batch in
  one transaction, validates it before commit, and grants only the roles a person confirmed.
- Check the result with `validate_batch`; reverse a batch with `rollback` if needed. Both are audited.
- Map legacy role names to A1 roles. Anything that does not map cleanly is a policy decision, not a code change.

## Step 2. Put the central policy in front of one function
- Choose one function (for example, "view record"). Route it through `GovernanceService` / `PolicyEngine`.
- Derive scope from the stored record, never from request parameters.
- Add negative tests: wrong department, inactive account, missing role, revoked role, too-high data level.

## Step 3. Replace functions one at a time (incremental replacement)
- Put a stable interface in front of the legacy code; replace the implementation behind it one function at a time.
- After each function: remove its local role checks, re-run the inventory, confirm the count went down.
- Keep both paths behind a switch until the new path passes its tests in a test environment.

## Step 4. Move logging to A2
- Emit A2 events for every decision; retire the legacy log format once consumers read A2.
- Check `module_coverage` reaches 100% for the migrated modules, and `verify_chain` stays intact.

## Step 5. Release through the governed pipeline
- Use the B1 template: tests, static analysis, dependency and secret scanning, SBOM, signed artifact.
- Record each release in the B2 ledger; check drift before each deployment.

## Step 6. Re-measure and report
- Repeat Step 0. Report before-and-after counts for targets 1, 8, 9 and 10 for the migrated applications only.

## Checklist per migrated function
- [ ] Local role checks removed (inventory shows none in the function's files)
- [ ] Central decision used; scope from the stored record
- [ ] Negative authorization tests pass
- [ ] A2 events emitted for allow and deny
- [ ] Legacy dependencies it used are removed or upgraded
- [ ] Released through the B1 gate and recorded in the B2 ledger
