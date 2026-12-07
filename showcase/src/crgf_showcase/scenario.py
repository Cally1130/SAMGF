"""Years 1-2 showcase: run every Years 1-2 deliverable on a synthetic dental clinic and
measure each roadmap target the way a pilot would (baseline vs. after adoption).

IMPORTANT: everything here is synthetic. The clinic, its applications, staff accounts,
patients, releases, requests and timings are generated from a fixed random seed and
the scenario assumptions listed with each target. No real patient data is used:
patients appear only as placeholder identifiers such as "patient-0001", with no
names, contact details, dates of birth or clinical information. The results show that each deliverable's
mechanism works and how each target is measured; they are NOT results from any
real institution and do not predict pilot results. A pilot records its own
baseline before adoption.
"""
from __future__ import annotations

import json
import random
import tempfile
from importlib import resources
from datetime import datetime, timedelta, timezone
from pathlib import Path

from crgf import __version__
from crgf.anomaly import memberships_from_db, run_rules
from crgf.audit import AuditTrail
from crgf.drift import ReleaseLedger, config_hash
from crgf.inventory import dependency_footprint, scan_permission_logic
from crgf.lifecycle import AccountLifecycle
from crgf.models import IdentityChange, Principal
from crgf.release import evaluate_release
from crgf.service import GovernanceService
from crgf.storage import Database
from crgf.workflow import WorkflowEngine

from .workflows import load_showcase_workflow

SEED = 2027
UTC = timezone.utc
AS_OF = datetime(2027, 6, 30, tzinfo=UTC)
CLINIC = "Synthetic Dental Clinic"
ORG = "synthetic-dental-clinic"
# (department id, department, the department's administrative application)
CLINIC_UNITS = [
    ("front-desk", "Front Desk and Scheduling", "appointment-scheduling"),
    ("billing", "Billing and Insurance Claims", "billing-and-claims"),
    ("patient-records", "Patient Records Office", "records-requests"),
    ("hygiene", "Hygiene Services", "recall-reminders"),
    ("general-dentistry", "General Dentistry", "operatory-scheduling"),
    ("orthodontics", "Orthodontics", "payment-plans"),
    ("imaging", "Dental Imaging", "imaging-access-requests"),
    ("administration", "Clinic Administration", "supply-ordering"),
]
DEPARTMENTS = [u[0] for u in CLINIC_UNITS]
APPS = [u[2] for u in CLINIC_UNITS]
PILOT = 2   # roadmap Years 1-2 milestone: at least 2 departments (front desk, billing)
PATIENT_DATA_LEVEL = 3   # synthetic policy: patient scheduling and billing data is level 3 (confidential)
# How the reference policy's neutral roles map to clinic staff in this scenario
ROLE_LABELS = {
    "reader": "staff who view schedules, accounts or requests",
    "editor": "staff who book appointments or update accounts",
    "app_admin": "practice manager for the department's application",
    "requester": "clinic staff requesting a supply or equipment purchase",
    "reviewer": "office manager",
    "approver": "clinic director",
}
SUPPLY_ITEMS = ["Sterilization pouches", "Nitrile gloves", "Impression material", "Intraoral camera",
                "Dental chair repair", "Imaging equipment service contract"]


def _patient(n: int) -> str:
    """Placeholder patient identifier. Not linked to any person."""
    return f"patient-{n % 4000 + 1:04d}"


def _pct_reduction(before, after):
    return 0.0 if before == 0 else (before - after) / before * 100


# ---------------------------------------------------------------- target 1 (A1 + D1)
def target_1_duplicated_permission_logic(rng):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for app in APPS:
            (root / app).mkdir()
            (root / app / "views.py").write_text(
                "def update_entry(user, entry):\n"
                "    if user.role == 'scheduler' or 'admin' in user.roles:\n"
                "        return save(entry)\n")
        before = scan_permission_logic(root)
        for app in APPS[:PILOT]:  # pilot applications move their checks to the central model (D1 playbook)
            (root / app / "views.py").write_text(
                "def update(service, actor, record_id, dept, payload):\n"
                "    # central decision: policy.evaluate( ) via GovernanceService\n"
                "    return service.put_record(actor, record_id, dept, payload)  # GovernanceService\n")
        after = scan_permission_logic(root)
    return {
        "id": 1, "target": "15-25% reduction in duplicated permission logic", "low": 15, "high": 25,
        "deliverables": ["A1", "D1"], "unit": "applications with their own permission logic",
        "baseline": before["count"], "after": after["count"],
        "change_pct": _pct_reduction(before["count"], after["count"]),
        "assumptions": [f"The clinic's {len(APPS)} departmental applications each have their own role checks "
                        "at baseline.",
                        f"The Years 1-2 pilot moves {PILOT} applications (appointment scheduling, and billing and "
                        "claims) to the central model, the roadmap's Years 1-2 milestone of at least 2 departments."],
        "mechanism": f"D1 inventory found local role checks in {before['count']} of {before['total']} applications "
                     f"before and {after['count']} after; migrated applications call the A1 policy engine.",
    }


# ---------------------------------------------------------------- target 2 (A1 + A3)
def target_2_access_misconfiguration(rng):
    db = Database()
    s = GovernanceService(db)
    audit = s.audit
    truth = set()
    people = {}
    for dept in DEPARTMENTS:
        for i in range(30):
            p = f"{dept}-staff-{i:02d}"
            s.create_or_update_person(p)
            role = "editor" if i < 8 else "reader"
            s.assign_role(p, ORG, dept, role)
            kind = "normal"
            if i in (0, 1):
                kind = "over"       # editor who never writes
            elif i in (10, 11):
                kind = "dormant"    # account with no activity
            people[p] = (dept, role, kind)
            if kind != "normal":
                truth.add((p, kind))
    pilot_depts = set(DEPARTMENTS[:PILOT])
    start = AS_OF - timedelta(days=90)
    n_event = 0
    for p, (dept, role, kind) in people.items():
        if dept not in pilot_depts or kind == "dormant":
            continue  # only integrated (pilot) applications emit A2 events
        app = APPS[DEPARTMENTS.index(dept)]
        for day in range(0, 90, 3):
            t = start + timedelta(days=day, hours=rng.randint(8, 17))
            n_event += 1
            audit.emit(actor=p, actor_type="person", action="record:read", outcome="allow", reason="authorized",
                       organization=ORG, department=dept, resource_id=_patient(n_event * 7),
                       data_level=PATIENT_DATA_LEVEL, occurred_at=t.isoformat(), source_module=app)
            if role == "editor" and kind == "normal" and rng.random() < 0.5:
                audit.emit(actor=p, actor_type="person", action="record:write", outcome="allow",
                           reason="authorized", organization=ORG, department=dept,
                           resource_id=_patient(n_event * 7), data_level=PATIENT_DATA_LEVEL,
                           occurred_at=(t + timedelta(minutes=5)).isoformat(), source_module=app)
    pilot_memberships = [m for m in memberships_from_db(db) if m["department"] in pilot_depts]
    findings = run_rules(audit.list_events(), pilot_memberships, s.policy.model, AS_OF)
    flagged = {(f.subject, "over" if f.rule_id == "A3-01" else "dormant") for f in findings
               if f.rule_id in ("A3-01", "A3-02")}
    pilot_truth = {t for t in truth if people[t[0]][0] in pilot_depts}
    true_pos = flagged & pilot_truth
    # Reviewer confirms each finding (human review); confirmed true positives are remediated.
    for p, kind in true_pos:
        dept = people[p][0]
        if kind == "over":
            s.assign_role(p, ORG, dept, "editor", enabled=False)
            s.assign_role(p, ORG, dept, "reader")
        else:
            s.assign_role(p, ORG, dept, people[p][1], enabled=False)
    remaining = len(truth) - len(true_pos)
    db.close()
    return {
        "id": 2, "target": "10-20% reduction in access misconfiguration incidents", "low": 10, "high": 20,
        "deliverables": ["A1", "A3"], "unit": "misconfigurations found in an access review",
        "baseline": len(truth), "after": remaining, "change_pct": _pct_reduction(len(truth), remaining),
        "assumptions": [f"{len(DEPARTMENTS)} clinic departments x 30 synthetic staff accounts. In each department, "
                        "2 staff can update appointments or accounts but never do (over-permissioned), and 2 "
                        "accounts belong to staff who no longer use them (dormant).",
                        f"Only the {PILOT} pilot departments (front desk, billing) are integrated, so only their "
                        "audit data is analyzed. The records accessed are placeholder patient IDs at data level 3.",
                        "A reviewer confirms each finding before it is remediated; no change is automatic."],
        "mechanism": f"A3 produced {len(flagged)} findings in the pilot departments: {len(true_pos)} true positives, "
                     f"{len(flagged - pilot_truth)} false positives, recall "
                     f"{(len(true_pos) / len(pilot_truth) * 100 if pilot_truth else 0):.0f}% on injected cases.",
    }


# ---------------------------------------------------------------- target 3 (B1)
BASELINE_DEPLOY_STEPS = [
    ("Run unit tests on the developer's machine", True),
    ("Run the static-analysis tool by hand and attach the report", True),
    ("Run the dependency scanner by hand", True),
    ("Search the diff for secrets by eye", True),
    ("Build the release artifact on a workstation", True),
    ("Compute and record the artifact checksum", True),
    ("Record the list of changed files for the release", True),
    ("Copy the ticket number into the release record", True),
    ("Email the release manager for approval", False),
    ("Wait for the security reviewer when access code changed", False),
    ("Copy the artifact to the server", False),
    ("Apply configuration changes on the server", False),
    ("Run the smoke test checklist", False),
    ("Announce the release to clinic staff", False),
]


def target_3_manual_deployment_steps(rng):
    manual_before = len(BASELINE_DEPLOY_STEPS)
    automated = [s for s, by_template in BASELINE_DEPLOY_STEPS if by_template]
    # Demonstrate that the gate evaluates the evidence the template produces, and blocks when a step is skipped.
    manifest = json.loads(resources.files("crgf_showcase").joinpath("data/release-manifest.json")
                          .read_text(encoding="utf-8"))
    gate_ok = gate_blocked = None
    if manifest:
        gate_ok = evaluate_release(manifest)["approved"]
        broken = json.loads(json.dumps(manifest))
        broken["gates"]["secret_scan"] = {"status": "fail", "findings": 1}
        gate_blocked = not evaluate_release(broken)["approved"]
    after = manual_before - len(automated)
    return {
        "id": 3, "target": "20-30% reduction in manual deployment steps", "low": 20, "high": 30,
        "deliverables": ["B1"], "unit": "manual steps per release",
        "baseline": manual_before, "after": after, "change_pct": _pct_reduction(manual_before, after),
        "assumptions": [f"A {manual_before}-step manual release procedure (listed in the appendix).",
                        "Steps the B1 template performs as pipeline jobs count as automated; approvals, "
                        "deployment and smoke tests stay manual."],
        "mechanism": (f"The B1 template automates {len(automated)} of {manual_before} steps. The release gate "
                      f"{'approved' if gate_ok else 'did not approve'} the complete example manifest and "
                      f"{'blocked' if gate_blocked else 'did not block'} the same manifest with a failed secret scan.") if manifest else f"The B1 template automates {len(automated)} steps.",
        "steps": BASELINE_DEPLOY_STEPS,
    }


# ---------------------------------------------------------------- targets 4 and 5 (B1 + B2)
def _releases(rng, n=40):
    out = []
    for i in range(n):
        cfg = {"db": {"pool": 10 + i % 3}, "features": {"export": i % 5 == 0}, "logging": {"level": "INFO"}}
        error = None
        r = rng.random()
        if r < 0.10:
            error = "unrecorded_manual_edit"    # running config differs from what was approved
        elif r < 0.15:
            error = "missing_setting"           # a key dropped on the server
        elif r < 0.25:
            error = "wrong_value_approved"      # wrong value went through approval: drift cannot see it
        out.append({"version": f"2.{i}.0", "config": cfg, "error": error,
                    "config_in_repo": rng.random() < 0.6, "deterministic_build": rng.random() < 0.9})
    return out


def target_4_and_5_release(rng):
    db = Database()
    ledger = ReleaseLedger(db, AuditTrail(db))
    releases = _releases(rng)
    rollbacks_before = sum(1 for r in releases if r["error"])
    caught = 0
    reproducible_before = sum(1 for r in releases if r["config_in_repo"] and r["deterministic_build"])
    reproducible_after = 0
    for r in releases:
        digest = config_hash({"artifact": r["version"]})
        ledger.record(r["version"], r["config"], digest, f"CHG-{3000 + int(r['version'].split('.')[1])}", "rm-1")
        running = json.loads(json.dumps(r["config"]))
        if r["error"] == "unrecorded_manual_edit":
            running["db"]["pool"] = 200
        elif r["error"] == "missing_setting":
            del running["logging"]
        if ledger.detect_drift(r["version"], running)["drift"]:
            caught += 1  # pre-deployment drift check stops the release; no rollback needed
        rebuilt_digest = digest if r["deterministic_build"] else config_hash({"artifact": r["version"], "ts": 1})
        if ledger.verify_reproducible(r["version"], r["config"], rebuilt_digest)["reproducible"]:
            reproducible_after += 1
    db.close()
    rollbacks_after = rollbacks_before - caught
    n = len(releases)
    t4 = {
        "id": 4, "target": "10-20% decrease in rollback incidents caused by configuration errors",
        "low": 10, "high": 20, "deliverables": ["B1", "B2"], "unit": "rollbacks from configuration errors",
        "baseline": rollbacks_before, "after": rollbacks_after,
        "change_pct": _pct_reduction(rollbacks_before, rollbacks_after),
        "assumptions": [f"{n} synthetic releases; configuration errors drawn at random: unrecorded manual edits "
                        "(10%), missing settings (5%) and wrong values that were approved (10%).",
                        "At baseline every configuration error reaches production and is rolled back."],
        "mechanism": f"B2 drift detection caught {caught} of {rollbacks_before} errors before deployment. "
                     "Errors approved with the wrong value are not detectable by drift checks and remain.",
    }
    t5 = {
        "id": 5, "target": "Improved release reproducibility (~20%)", "low": 20, "high": 20,
        "deliverables": ["B2"], "unit": "releases rebuildable identically (of %d)" % n,
        "baseline": reproducible_before, "after": reproducible_after,
        "change_pct": (reproducible_after - reproducible_before) / reproducible_before * 100 if reproducible_before else 0,
        "higher_is_better": True,
        "assumptions": ["At baseline a release can be rebuilt only if its configuration happened to be in version "
                        "control (60%) and its build is deterministic (90%).",
                        "After adoption every release's configuration is recorded by B2; builds stay 90% deterministic."],
        "mechanism": f"B2 verified {reproducible_after} of {n} releases as reproducible (configuration hash and "
                     "artifact digest both matched on rebuild).",
    }
    return t4, t5


# ---------------------------------------------------------------- target 6 (A1 delegated administration)
def target_6_support_tickets(rng):
    db = Database()
    s = GovernanceService(db)
    pilot = set(DEPARTMENTS[:PILOT])
    for dept in DEPARTMENTS:
        owner = f"{dept}-practice-manager"
        s.create_or_update_person(owner)
        s.assign_role(owner, ORG, dept, "app_admin")
    roles = ["reader"] * 50 + ["editor"] * 20 + ["requester"] * 10 + ["reviewer"] * 5 + ["approver"] * 10 + \
            ["data_steward"] * 5
    access_requests, other_minor = 600, 400
    self_served = 0
    for k in range(access_requests):
        dept = rng.choice(DEPARTMENTS)
        role = rng.choice(roles)
        person = f"{dept}-new-staff-{k:03d}"
        s.create_or_update_person(person)
        if dept in pilot and s.policy.model.can_grant(["app_admin"], role):
            s.grant_role(Principal(f"{dept}-practice-manager", True), person, ORG, dept, role)  # audited, no IT ticket
            self_served += 1
    before = access_requests + other_minor
    after = before - self_served
    db.close()
    return {
        "id": 6, "target": "15-25% reduction in minor IT support tickets", "low": 15, "high": 25,
        "deliverables": ["A1"], "unit": "minor IT tickets per year",
        "baseline": before, "after": after, "change_pct": _pct_reduction(before, after),
        "assumptions": [f"{before} minor tickets a year: {access_requests} access changes and {other_minor} other.",
                        "Access requests are spread evenly across departments; 85% ask for a delegable role.",
                        f"Delegated administration is available only in the {PILOT} pilot applications."],
        "mechanism": f"{self_served} access changes were made by practice managers through audited delegated "
                     "administration (A1 may_grant); non-delegable roles still went to IT.",
    }


# ---------------------------------------------------------------- target 7 (C1)
def target_7_approval_time(rng):
    db = Database()
    s = GovernanceService(db)
    for p, role in (("req", "requester"), ("rev", "reviewer"), ("app", "approver")):
        s.create_or_update_person(p)
        s.assign_role(p, ORG, "administration", role)
    engine = WorkflowEngine(db, load_showcase_workflow("dental-supply-approval"), s.policy, s.audit)
    before_hours, after_hours = [], []
    start = datetime(2027, 2, 1, 9, tzinfo=UTC)
    for i in range(120):
        amount = rng.choice([500, 2000, 4000, 8000, 15000, 30000])
        decision = [rng.uniform(1, 6) for _ in range(2)]
        # baseline: every request goes to review then approval by email; notice delay 4-16 h per hand-off
        before_hours.append(sum(rng.uniform(4, 16) + d for d in decision))
        # after: in-app task queue (notice delay 1-8 h); review only above the template's threshold
        t = start + timedelta(days=i)
        inst = engine.start(Principal("req", True), ORG, "administration",
                            {"title": SUPPLY_ITEMS[i % len(SUPPLY_ITEMS)],
                             "requester_unit": DEPARTMENTS[i % len(DEPARTMENTS)], "amount": amount},
                            at=t.isoformat())
        if engine.status(inst)["current_step"] == "review":
            t += timedelta(hours=rng.uniform(1, 8) + decision[0])
            engine.act(inst, Principal("rev", True), at=t.isoformat())
        t += timedelta(hours=rng.uniform(1, 8) + decision[1])
        engine.act(inst, Principal("app", True), at=t.isoformat())
        after_hours.append(engine.cycle_time_hours(inst))
    db.close()
    b, a = sum(before_hours) / len(before_hours), sum(after_hours) / len(after_hours)
    return {
        "id": 7, "target": "10-20% decrease in approval workflow processing time", "low": 10, "high": 20,
        "deliverables": ["C1"], "unit": "mean hours from request to final approval",
        "baseline": round(b, 1), "after": round(a, 1), "change_pct": _pct_reduction(b, a),
        "assumptions": ["120 synthetic supply and equipment purchase requests from clinic departments (for example "
                        "sterilization pouches, an intraoral camera, a dental chair repair); decision time 1-6 h per "
                        "step in both cases.",
                        "Baseline: every purchase request is reviewed by the office manager and approved by the clinic director by email, 4-16 h before each person notices it.",
                        "After: the C1 template routes in the application (1-8 h to notice), and requests at or below "
                        "10,000 skip review under its routing rule."],
        "mechanism": "All 120 requests ran through the C1 purchase-approval template with role checks, separation of duties, document "
                     "generation and an audit event for every step; cycle times come from the engine's timestamps.",
    }


# ---------------------------------------------------------------- target 8 (D1)
def target_8_legacy_dependencies(rng):
    catalog = {"legacy-pms-connector": {"status": "unsupported"}, "xmlparse": {"status": "legacy"},
               "dbdriver": {"status": "supported", "min_supported": "5.0"},
               "claims-edi-v1": {"status": "unsupported"}, "web": {"status": "supported"}}
    legacy_reqs = "legacy-pms-connector==1.2\nxmlparse==0.9\ndbdriver==4.1\nclaims-edi-v1==2.0\n"
    modern_reqs = "web==4.2\ndbdriver==5.3\n"
    before = sum(dependency_footprint(legacy_reqs, catalog)["count"] for _ in APPS)
    after = sum(dependency_footprint(modern_reqs if i < PILOT else legacy_reqs, catalog)["count"]
                for i, _ in enumerate(APPS))
    return {
        "id": 8, "target": "20-30% reduction in legacy dependency footprint in critical systems", "low": 20,
        "high": 30, "deliverables": ["D1"], "unit": "legacy or unsupported dependencies",
        "baseline": before, "after": after, "change_pct": _pct_reduction(before, after),
        "assumptions": [f"Each of the {len(APPS)} synthetic applications starts with the same 4 legacy dependencies.",
                        f"The {PILOT} pilot applications are modernized with the D1 playbook."],
        "mechanism": "The D1 dependency inventory counted legacy and below-supported versions against a "
                     "lifecycle catalog before and after modernization.",
    }


# ---------------------------------------------------------------- target 9 (A2)
def target_9_audit_coverage(rng):
    db = Database()
    s = GovernanceService(db, module="appointment-scheduling")
    s.create_or_update_person("u1")
    s.assign_role("u1", ORG, "front-desk", "reader")
    s.create_or_update_person("owner")
    s.assign_role("owner", ORG, "front-desk", "app_admin")
    # placeholder appointment: no name, contact details, date of birth or clinical information
    s.insert_synthetic_record("appointment-0001", ORG, "front-desk",
                              {"patient": _patient(0), "slot": "2027-06-14T09:00", "synthetic": True},
                              data_level=PATIENT_DATA_LEVEL)
    s.get_record(Principal("u1", True), "appointment-0001", "front-desk")
    s.create_or_update_person("u2")
    s.grant_role(Principal("owner", True), "u2", ORG, "front-desk", "reader")
    AccountLifecycle(db).apply(IdentityChange("u2", False, date_(2027, 6, 1), "approved-hr-adapter", "ev-1"),
                               date_(2027, 6, 30))
    for p, role in (("req", "requester"), ("app", "approver")):
        s.create_or_update_person(p)
        s.assign_role(p, ORG, "administration", role)
    engine = WorkflowEngine(db, load_showcase_workflow("dental-supply-approval"), s.policy, s.audit)
    inst = engine.start(Principal("req", True), ORG, "administration",
                        {"title": "Nitrile gloves", "requester_unit": "hygiene", "amount": 400})
    engine.act(inst, Principal("app", True))
    ReleaseLedger(db, s.audit).record("1.0.0", {"a": 1}, "c" * 64, "CHG-1", "rm-1")
    modules = ["appointment-scheduling", "role-administration", "identity-lifecycle", "workflow:dental-supply-approval",
               "release-ledger"]
    cov = s.audit.module_coverage(modules)
    chain = s.audit.verify_chain()
    events = len(s.audit.list_events())
    db.close()
    return {
        "id": 9, "target": "Full audit traceability coverage for integrated modules", "low": 100, "high": 100,
        "deliverables": ["A2"], "unit": "% of integrated modules emitting A2 events",
        "baseline": 0, "after": round(cov["share"] * 100), "change_pct": None, "coverage": True,
        "assumptions": ["Baseline: the clinic's integrated modules keep their own log formats, so none emits the standard "
                        "A2 event (0%).", f"{len(modules)} modules are integrated in the pilot."],
        "mechanism": f"{len(cov['emitting'])} of {len(modules)} modules emitted A2 events ({events} events); "
                     + ("the hash chain verified intact." if chain["intact"] else "the hash chain FAILED verification."),
    }


def date_(y, m, d):
    from datetime import date
    return date(y, m, d)


def compute(seed: int = SEED) -> dict:
    rng = random.Random(seed)
    t4, t5 = None, None
    results = [target_1_duplicated_permission_logic(rng), target_2_access_misconfiguration(rng),
               target_3_manual_deployment_steps(rng)]
    t4, t5 = target_4_and_5_release(rng)
    results += [t4, t5, target_6_support_tickets(rng), target_7_approval_time(rng),
                target_8_legacy_dependencies(rng), target_9_audit_coverage(rng)]
    for r in results:
        if r.get("coverage"):
            r["status"] = "meets" if r["after"] >= r["low"] else "below"
        elif r["change_pct"] is None:
            r["status"] = "n/a"
        elif r["change_pct"] < r["low"]:
            r["status"] = "below"
        elif r["change_pct"] > r["high"]:
            r["status"] = "above"
        else:
            r["status"] = "within"
    return {"framework_version": __version__, "seed": seed, "as_of": AS_OF.date().isoformat(),
            "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "synthetic": True, "contains_real_patient_data": False, "institution": CLINIC,
            "units": [{"id": u[0], "department": u[1], "application": u[2], "pilot": i < PILOT}
                      for i, u in enumerate(CLINIC_UNITS)],
            "role_labels": ROLE_LABELS, "patient_data_level": PATIENT_DATA_LEVEL,
            "pilot_departments": PILOT, "departments": len(DEPARTMENTS), "targets": results}


def run(out_dir: Path, seed: int = SEED) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    data = compute(seed)
    (out_dir / "results.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    pdf = out_dir / "Years1-2_Showcase_Report.pdf"
    try:
        from .report_pdf import build_pdf
    except ImportError:
        return {"results": str(out_dir / "results.json"), "pdf": None,
                "note": "install reportlab (pip install -e showcase) to write the PDF"}
    build_pdf(data, pdf)
    return {"results": str(out_dir / "results.json"), "pdf": str(pdf),
            "targets": [{"id": r["id"], "change_pct": r["change_pct"], "status": r["status"]} for r in data["targets"]]}
