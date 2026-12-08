"""Command line entry point. Everything runs locally on synthetic data; no network or credentials."""
import argparse
import json
import sys
from pathlib import Path

from .analysis import review_source
from .migration import plan_merges
from .models import LegacyAccount, Principal
from .ops import triage
from .release import evaluate_release, release_decision
from .rolemodel import PolicyError, RoleModel, validate_policy
from .service import AccessDenied, GovernanceService
from .storage import Database


def demo():
    db = Database()
    app = GovernanceService(db)
    app.create_or_update_person("person-001")
    app.assign_role("person-001", "org-demo", "dept-a", "reader")
    app.insert_synthetic_record("rec-a", "org-demo", "dept-a", {"synthetic": "alpha"})
    app.insert_synthetic_record("rec-b", "org-demo", "dept-b", {"synthetic": "beta"})
    actor = Principal("person-001", True)
    permitted = app.get_record(actor, "rec-a", "dept-a")
    try:
        app.get_record(actor, "rec-b", "dept-a")
        denied = False
    except AccessDenied:
        denied = True
    results = {"allowed_read": permitted, "cross_department_denied": denied,
               "audit": app.audit.export_events(), "audit_chain": app.audit.verify_chain(),
               "legacy_merge_plan": plan_merges([LegacyAccount("old-01", "person-001", "dept-a", "reader", True),
                                                 LegacyAccount("old-02", "person-001", "dept-b", "editor", True)]),
               "code_review": review_source("def endpoint():\n    if is_authenticated(user):\n        return record\n"),
               "release": release_decision({"unit_tests": True, "authorization_negative_tests": True,
                                            "static_analysis": True, "security_scan": True, "human_approval": False}),
               "triage": triage({"kind": "authorization_denied"})}
    print(json.dumps(results, indent=2))
    db.close()


def _out(obj, ok=True):
    print(json.dumps(obj, indent=2))
    return 0 if ok else 1


def _ai_review(args, refactor: bool = False) -> int:
    """Demonstration wiring: an in-memory store with one synthetic developer in one department.
    An organization replaces this with its identity adapter, persistent audit store and model registry."""
    from .aigov import ApprovedModel, ModelRegistry
    from .aireview import GovernedAIReview, LocalHTTPModel, OfflineRuleReviewer, RefactorRequest, ReviewRequest
    from .service import GovernanceService
    from .storage import Database

    db = Database()
    svc = GovernanceService(db)
    svc.create_or_update_person(args.developer)
    svc.assign_role(args.developer, "example-org", "example-dept", "developer")
    models = [ApprovedModel("offline-rule-reviewer", 2, "local")]
    connectors = [OfflineRuleReviewer()]
    if args.endpoint:
        models.append(ApprovedModel("local-model", 2, "local"))
        connectors.append(LocalHTTPModel("local-model", args.endpoint, args.local_model_name))
    gw = GovernedAIReview(svc.policy, svc.audit, ModelRegistry(models), connectors)
    files = {p: Path(p).read_text(encoding="utf-8") for p in args.paths}
    if refactor:
        result = gw.propose_refactor(Principal(args.developer, True),
                                     RefactorRequest(args.change, "example-org", "example-dept", args.data_level,
                                                     files, args.model, args.instruction))
        result.pop("sent", None)
        result["note"] = "Proposal only. A person reviews the diff and applies it; nothing was written."
        result["audit_event"] = svc.audit.export_events()[-1]
        if args.usage_out and result.get("usage"):
            Path(args.usage_out).write_text(json.dumps([result["usage"]], indent=2), encoding="utf-8")
        return _out(result, ok=result["status"] in ("pending_human_decision", "no_change"))
    result = gw.review(Principal(args.developer, True),
                       ReviewRequest(args.change, "example-org", "example-dept", args.data_level, files, args.model))
    result.pop("sent", None)
    result["audit_event"] = svc.audit.export_events()[-1]
    if args.usage_out and result["usage"]:
        Path(args.usage_out).write_text(json.dumps([result["usage"]], indent=2), encoding="utf-8")
    return _out(result, ok=result["status"] == "completed")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="samgf", description="Secure AI-Assisted Modernization and Governance Framework")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="Run the synthetic cross-department governance demo")
    scan = sub.add_parser("scan", help="Offline heuristic scan of a source file")
    scan.add_argument("path")

    pol = sub.add_parser("policy", help="A1: validate or test a role-model policy file")
    pol.add_argument("action", choices=["validate", "test"])
    pol.add_argument("path", nargs="?", help="policy JSON (default: bundled reference policy)")

    gate = sub.add_parser("gate", help="B1: evaluate a release manifest (fails closed)")
    gate.add_argument("manifest")
    gate.add_argument("--artifact", help="artifact file whose sha256 must match the manifest")
    gate.add_argument("--ai-usage", help="ai-usage.json written by 'samgf ai-review' for this change")

    air = sub.add_parser("ai-review", help="B3: run a governed, advisory AI code review (demonstration identities)")
    air.add_argument("paths", nargs="+", help="source files to review")
    air.add_argument("--change", required=True, help="change ticket id, e.g. CHG-3107")
    air.add_argument("--developer", default="developer-a", help="the developer requesting the review")
    air.add_argument("--data-level", type=int, default=2, help="protection level of the repository's code")
    air.add_argument("--model", default="offline-rule-reviewer",
                     help="offline-rule-reviewer (default, no AI service) or local-model (needs --endpoint)")
    air.add_argument("--endpoint", help="loopback URL of a locally hosted model, e.g. http://127.0.0.1:11434/api/generate")
    air.add_argument("--local-model-name", default="local-code-model")
    air.add_argument("--usage-out", help="write the usage record (for the release gate) to this file")

    arf = sub.add_parser("ai-refactor", help="B3: get an AI-proposed refactoring through the governed path; "
                                             "prints the diff, never writes files (demonstration identities)")
    arf.add_argument("paths", nargs="+")
    arf.add_argument("--change", required=True)
    arf.add_argument("--instruction", default="Add missing authorization checks and keep protected data out of source code.")
    arf.add_argument("--developer", default="developer-a")
    arf.add_argument("--data-level", type=int, default=2)
    arf.add_argument("--model", default="offline-rule-reviewer")
    arf.add_argument("--endpoint")
    arf.add_argument("--local-model-name", default="local-code-model")
    arf.add_argument("--usage-out")

    vul = sub.add_parser("vulns", help="D1: count the known vulnerability backlog in a pip-audit JSON report")
    vul.add_argument("report")

    tri = sub.add_parser("triage", help="Operations: redacted, severity-ordered incident summaries from a log file")
    tri.add_argument("log")

    scr = sub.add_parser("screen", help="B3: screen a prompt or code file for protected data and secrets")
    scr.add_argument("path")
    scr.add_argument("--redact", action="store_true")

    wf = sub.add_parser("workflow", help="C1: validate a workflow definition against the role model")
    wf.add_argument("path", nargs="?", help="workflow JSON (default: bundled document-approval template)")

    inv = sub.add_parser("inventory", help="D1: find applications with their own permission logic")
    inv.add_argument("root")

    args = parser.parse_args(argv)
    if args.command == "demo":
        demo()
        return 0
    if args.command == "scan":
        return _out(review_source(Path(args.path).read_text(encoding="utf-8")))
    if args.command == "policy":
        if args.path:
            raw = json.loads(Path(args.path).read_text(encoding="utf-8"))
            errors = validate_policy(raw)
            if errors:
                return _out({"valid": False, "errors": errors}, ok=False)
            model = RoleModel.from_dict(raw)
        else:
            model = RoleModel.reference()
        if args.action == "validate":
            return _out({"valid": True, "policy": f"{model.policy_id}@{model.version}", "roles": len(model.roles)})
        results = model.run_tests()
        return _out({"passed": sum(r["passed"] for r in results), "total": len(results), "results": results},
                    ok=all(r["passed"] for r in results))
    if args.command == "gate":
        usage = json.loads(Path(args.ai_usage).read_text(encoding="utf-8")) if args.ai_usage else None
        result = evaluate_release(json.loads(Path(args.manifest).read_text(encoding="utf-8")),
                                  artifact_path=args.artifact, ai_usage=usage)
        return _out(result, ok=result["approved"])
    if args.command == "ai-review":
        return _ai_review(args)
    if args.command == "ai-refactor":
        return _ai_review(args, refactor=True)
    if args.command == "vulns":
        from .inventory import vulnerability_backlog
        result = vulnerability_backlog(json.loads(Path(args.report).read_text(encoding="utf-8")))
        return _out(result)
    if args.command == "triage":
        from .ops import incident_report
        return _out(incident_report(Path(args.log).read_text(encoding="utf-8").splitlines()))
    if args.command == "screen":
        from .aigov import redact, screen
        text = Path(args.path).read_text(encoding="utf-8")
        if args.redact:
            clean, findings = redact(text)
            return _out({"findings": findings, "redacted": clean}, ok=not findings)
        findings = screen(text)
        return _out({"findings": findings}, ok=not findings)
    if args.command == "workflow":
        from .workflow import load_template, validate_definition
        defn = json.loads(Path(args.path).read_text(encoding="utf-8")) if args.path else load_template("document-approval")
        errors = validate_definition(defn, RoleModel.reference())
        return _out({"valid": not errors, "errors": errors}, ok=not errors)
    if args.command == "inventory":
        from .inventory import scan_permission_logic
        return _out(scan_permission_logic(args.root))
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PolicyError as exc:
        print(json.dumps({"valid": False, "errors": [str(exc)]}))
        sys.exit(1)
