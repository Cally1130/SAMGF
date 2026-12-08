# B3. Guidelines for Governed AI-Assisted Development

These guidelines cover AI coding assistants and AI code-review tools used on institutional applications
that hold protected data. Tooling: `src/samgf/aigov.py` (`samgf screen`), the governed review path in
`src/samgf/aireview.py` (`samgf ai-review`), and the B1 release gate.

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
7. **Record AI use.** Every AI review is an A2 audit event linked to the change ticket. Also mark AI-assisted
   changes in the pull request or release manifest (`ai_assisted: true`); the B1 gate fails a release whose
   recorded AI use is not declared.

## The governed review path (`samgf.aireview`)
Every AI code-review request goes through `GovernedAIReview.review`, in this order:

| Step | Control | Refused or recorded as |
|---|---|---|
| 1 | The AI agent acts for a verified, active developer with the `developer` role in the repository's department, and within both the agent's and the developer's scope (A1, permission `code:ai_review`) | `agent_without_active_delegator`, `delegator_has_no_department_membership`, `agent_scope_exceeded` |
| 2 | The model is registered and approved for the repository's data level | `model_not_approved`, `data_level_exceeds_model_approval` |
| 3 | The code is screened and redacted before it leaves | redaction counts by type |
| 4 | The model is called through a connector | `model_call_failed` (audited as `error`; nothing applied) |
| 5 | An A2 event records the agent, the developer, the model, its hosting, the data level and the number of redactions. **The code and the model's output are not written to the audit trail.** | `allow`, `deny` or `error` event |
| 6 | Suggestions are returned marked `advisory`; nothing is applied automatically | - |
| 7 | `ai_usage_for_change` reads the change's AI reviews back from the audit trail; the B1 gate then requires a reviewer other than the author and the developer who used the AI tool | gate failure |

Connectors:
- `OfflineRuleReviewer`: deterministic, contains no AI, needs no service. The default, and what the tests use.
- `LocalHTTPModel`: optional, for a locally hosted model over HTTP. Refuses non-loopback endpoints unless
  explicitly allowed. Adjust its request and response shape to your model server.
- Your own: any object with a `name` and a `review(files)` method. It receives only redacted code.

```bash
samgf ai-review examples/vulnerable_endpoint.py --change CHG-2041 --usage-out ai-usage.json
samgf gate examples/release-manifest.json --ai-usage ai-usage.json
```
The CLI wires synthetic demonstration identities. An organization connects its identity adapter, persistent
audit store and model registry instead.

## AI-assisted refactoring (`propose_refactor`, `decide`)
The same path handles AI-proposed code changes, under the permission `code:ai_refactor`:

1. Steps 1-3 above apply (identity and scope, model approval, screening). Redaction uses numbered placeholders
   (`[REDACTED:email:1]`), so the model never sees the values and accepted text can be restored.
2. The proposal is checked before anyone can accept it. It is refused, and audited as a denial, if it changes a
   file that was not in the request, invents or duplicates a placeholder, or contains protected data or a secret.
3. An audit event records the proposal (model, redactions, files, lines added and removed), not its content.
4. The proposal is **held**. A person with the `developer` role in the repository's department accepts or rejects
   it (`decide`), and that decision is audited. Only accepted text is returned, with the original values restored.
   **The framework never writes code**: the developer applies it through normal version control.
5. The release gate counts the proposal as AI use for the change (`ai_usage_for_change`) and requires an
   independent human review.

```bash
samgf ai-refactor examples/vulnerable_endpoint.py --change CHG-2041   # prints the proposed diff; writes nothing
```
A connector supports refactoring if it has a `refactor(files, instruction)` method returning the proposed full
text of each changed file. `LocalHTTPModel` asks the model for the revised file in a fenced code block.

### Measuring it (target 13)
`refactoring_metrics(audit, ai_assisted_changes, files_before, files_after)` measures the Years 1-2 milestone
"embed LLM-assisted refactoring tools" from the audit trail:
- **Governance coverage**: of the changes in which AI tools changed code (for example, every release manifest with
  `ai_assisted: true` in the selected workflows), the share whose AI refactoring went through this path and whose
  held proposals were all accepted or rejected by a person. Changes outside the path are listed by ticket.
- **Effect**: security findings of the review rule in the given code before and after the accepted proposals were
  applied.
- For information: proposals held, accepted, rejected, awaiting a decision and refused by the path (with reasons),
  and the acceptance rate.

## What the screening detects
Social Security numbers, e-mail addresses, U.S. phone numbers, labeled record numbers (MRN, student ID,
employee ID), labeled dates of birth, card numbers (Luhn-checked), AWS access keys, private-key blocks and
credential assignments. These are pattern checks: they reduce exposure but do not guarantee it. Institutions
should add detectors for their own identifier formats.

## Checklist for a team adopting these guidelines
- [ ] Register approved models and their data levels, and a connector for each.
- [ ] Give developers the `developer` role in their repository's department; route all AI reviews through `GovernedAIReview`.
- [ ] Add institution-specific identifier patterns to the detectors.
- [ ] Turn on the B1 gate's AI-review check (`ai_assisted` in the manifest).
- [ ] Give each AI agent its own identity in the A1 policy, with `requires_delegation`.
- [ ] Train developers on rules 1-7; review exceptions monthly from the A2 audit data.
