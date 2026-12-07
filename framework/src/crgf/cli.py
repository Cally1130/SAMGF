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


def main(argv=None):
    parser = argparse.ArgumentParser(prog="crgf", description="Central Role Governance Framework")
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
        result = evaluate_release(json.loads(Path(args.manifest).read_text(encoding="utf-8")),
                                  artifact_path=args.artifact)
        return _out(result, ok=result["approved"])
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
