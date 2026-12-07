"""Local synthetic demonstration with no network/credentials."""
import argparse
import json
from .storage import Database
from .service import GovernanceService, AccessDenied
from .models import Principal, LegacyAccount
from .migration import plan_merges
from .analysis import review_source
from .release import release_decision
from .ops import triage


def demo():
    db=Database()
    app=GovernanceService(db)
    app.create_or_update_person("person-001")
    app.assign_role("person-001","org-demo","dept-a","reader")
    app.insert_synthetic_record("rec-a","org-demo","dept-a",{"synthetic":"alpha"})
    app.insert_synthetic_record("rec-b","org-demo","dept-b",{"synthetic":"beta"})
    actor=Principal("person-001",True)
    permitted=app.get_record(actor,"rec-a","dept-a")
    try:
        app.get_record(actor,"rec-b","dept-a")
        denied=False
    except AccessDenied:
        denied=True
    results={"allowed_read":permitted,"cross_department_denied":denied,
             "audit":app.audit.list_events(),
             "legacy_merge_plan":plan_merges([LegacyAccount("old-01","person-001","dept-a","reader",True),
                                               LegacyAccount("old-02","person-001","dept-b","editor",True)]),
             "code_review":review_source("def endpoint():\n    if is_authenticated(user):\n        return record\n"),
             "release":release_decision({"unit_tests":True,"authorization_negative_tests":True,
                                          "static_analysis":True,"security_scan":True,"human_approval":False}),
             "triage":triage({"kind":"authorization_denied"})}
    print(json.dumps(results,indent=2))
    db.close()


def main():
    parser=argparse.ArgumentParser(prog="crgf",description="Central Role Governance Framework")
    sub=parser.add_subparsers(dest="command",required=True)
    sub.add_parser("demo",help="Run synthetic cross-organization governance demo")
    scan=sub.add_parser("scan",help="Offline heuristic scan of a source file")
    scan.add_argument("path")
    args=parser.parse_args()
    if args.command=="demo": demo()
    elif args.command=="scan":
        from pathlib import Path
        print(json.dumps(review_source(Path(args.path).read_text(encoding="utf-8")),indent=2))

if __name__=="__main__": main()
