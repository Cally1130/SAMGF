import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from samgf.aigov import ApprovedModel, ModelRegistry, prepare_prompt, redact, review_requirement, screen
from samgf.anomaly import RulesConfig, evaluate, memberships_from_db, run_rules
from samgf.audit import AuditTrail, validate_event
from samgf.drift import ReleaseLedger, config_hash
from samgf.inventory import dependency_footprint, scan_permission_logic
from samgf.models import Principal
from samgf.policy import PolicyEngine
from samgf.release import evaluate_release
from samgf.rolemodel import PolicyError, RoleModel, validate_policy
from samgf.service import AccessDenied, GovernanceService
from samgf.storage import Database
from samgf.workflow import WorkflowEngine, WorkflowError, load_template, validate_definition

UTC = timezone.utc


class A1RoleModel(unittest.TestCase):
    def setUp(self):
        self.m = RoleModel.reference()

    def test_reference_policy_tests_pass(self):
        results = self.m.run_tests()
        self.assertTrue(results and all(r["passed"] for r in results), results)

    def test_inheritance_and_explicit_deny(self):
        self.assertIn("record:read", self.m.role_permissions("data_steward"))
        self.assertNotIn("record:write", self.m.role_permissions("auditor"))

    def test_invalid_policy_rejected(self):
        raw = {"policy_id": "x", "version": "1", "data_levels": {"1": "p"}, "permissions": {"a": ""},
               "roles": {"r": {"permissions": ["b"], "inherits": ["ghost"], "max_data_level": 1}}}
        errors = validate_policy(raw)
        self.assertTrue(any("undeclared permission" in e for e in errors))
        self.assertTrue(any("unknown role" in e for e in errors))
        with self.assertRaises(PolicyError):
            RoleModel.from_dict(raw)

    def test_inheritance_cycle_rejected(self):
        raw = {"policy_id": "x", "version": "1", "data_levels": {"1": "p"}, "permissions": {"a": ""},
               "roles": {"r1": {"inherits": ["r2"], "max_data_level": 1}, "r2": {"inherits": ["r1"], "max_data_level": 1}}}
        self.assertTrue(any("cycle" in e for e in validate_policy(raw)))

    def test_agent_without_delegation_rejected_by_validator(self):
        raw = {"policy_id": "x", "version": "1", "data_levels": {"1": "p"}, "permissions": {"a": ""},
               "roles": {"r": {"permissions": ["a"], "max_data_level": 1}},
               "ai_agents": {"bot": {"permissions": ["a"], "max_data_level": 1, "requires_delegation": False}}}
        self.assertTrue(any("on behalf of a user" in e for e in validate_policy(raw)))

    def test_delegated_admin_limits(self):
        self.assertTrue(self.m.can_grant(["app_admin"], "reader"))
        self.assertFalse(self.m.can_grant(["app_admin"], "approver"))
        self.assertFalse(self.m.can_grant(["reader"], "reader"))


class A1Enforcement(unittest.TestCase):
    def setUp(self):
        self.db = Database()
        self.s = GovernanceService(self.db)
        for p in ("u1", "owner", "steward"):
            self.s.create_or_update_person(p)
        self.s.assign_role("u1", "org", "d1", "reader")
        self.s.assign_role("owner", "org", "d1", "app_admin")
        self.s.assign_role("steward", "org", "d1", "data_steward")
        self.s.insert_synthetic_record("low", "org", "d1", {"v": 1}, data_level=2)
        self.s.insert_synthetic_record("high", "org", "d1", {"v": 2}, data_level=4)

    def tearDown(self):
        self.db.close()

    def test_data_level_boundary(self):
        self.s.get_record(Principal("u1", True), "low", "d1")
        with self.assertRaises(AccessDenied):
            self.s.get_record(Principal("u1", True), "high", "d1")
        self.assertEqual(self.s.audit.list_events()[-1]["reason"], "data_level_exceeds_role")
        self.s.get_record(Principal("steward", True), "high", "d1")

    def test_ai_agent_bounded_by_user_and_agent_scope(self):
        agent = Principal("code-review-assistant", True, kind="ai_agent", on_behalf_of="u1")
        self.assertEqual(self.s.get_record(agent, "low", "d1")["id"], "low")
        with self.assertRaises(AccessDenied):
            self.s.put_record(agent, "low", "d1", {"v": 9})
        # even with a powerful delegator, the agent keeps its own data-level limit
        strong = Principal("code-review-assistant", True, kind="ai_agent", on_behalf_of="steward")
        with self.assertRaises(AccessDenied):
            self.s.get_record(strong, "high", "d1")
        orphan = Principal("code-review-assistant", True, kind="ai_agent")
        with self.assertRaises(AccessDenied):
            self.s.get_record(orphan, "low", "d1")
        last = self.s.audit.list_events()[-1]
        self.assertEqual(last["actor_type"], "ai_agent")

    def test_delegated_administration_is_audited(self):
        self.s.create_or_update_person("new")
        self.s.grant_role(Principal("owner", True), "new", "org", "d1", "reader")
        self.s.get_record(Principal("new", True), "low", "d1")
        with self.assertRaises(AccessDenied):
            self.s.grant_role(Principal("owner", True), "new", "org", "d1", "approver")
        reasons = [e["reason"] for e in self.s.audit.list_events() if e["action"] == "membership:grant"]
        self.assertEqual(reasons, ["authorized", "role_not_delegable"])


class A2Audit(unittest.TestCase):
    def setUp(self):
        self.db = Database()
        self.s = GovernanceService(self.db)
        self.s.create_or_update_person("u1")
        self.s.assign_role("u1", "org", "d1", "reader")
        self.s.insert_synthetic_record("r", "org", "d1", {"v": 1})

    def tearDown(self):
        self.db.close()

    def test_events_match_schema(self):
        self.s.get_record(Principal("u1", True), "r", "d1")
        with self.assertRaises(AccessDenied):
            self.s.get_record(Principal("u1", True), "r", "d2")
        for e in self.s.audit.export_events():
            self.assertEqual(validate_event(e), [], e)

    def test_hash_chain_detects_tampering(self):
        for _ in range(3):
            self.s.get_record(Principal("u1", True), "r", "d1")
        self.assertTrue(self.s.audit.verify_chain()["intact"])
        with self.db.transaction() as c:
            c.execute("UPDATE audit_events SET outcome='deny' WHERE sequence=2")
        self.assertEqual(self.s.audit.verify_chain(), {"intact": False, "broken_at_sequence": 2})

    def test_deletion_detected(self):
        for _ in range(3):
            self.s.get_record(Principal("u1", True), "r", "d1")
        with self.db.transaction() as c:
            c.execute("DELETE FROM audit_events WHERE sequence=2")
        self.assertFalse(self.s.audit.verify_chain()["intact"])

    def test_module_coverage(self):
        self.s.get_record(Principal("u1", True), "r", "d1")
        cov = self.s.audit.module_coverage(["records-service", "workflow:x"])
        self.assertEqual(cov["share"], 0.5)
        self.assertEqual(cov["missing"], ["workflow:x"])

    def test_agent_event_requires_delegator(self):
        with self.assertRaises(ValueError):
            AuditTrail(self.db).emit(actor="bot", actor_type="ai_agent", action="record:read", outcome="allow", reason="x")
        denied = AuditTrail(self.db).emit(actor="bot", actor_type="ai_agent", action="record:read", outcome="deny",
                                          reason="agent_without_active_delegator")
        self.assertEqual(denied["on_behalf_of"], "")


class A3Anomalies(unittest.TestCase):
    def test_rules_detect_injected_cases(self):
        db = Database()
        s = GovernanceService(db)
        audit = s.audit
        as_of = datetime(2027, 3, 31, tzinfo=UTC)
        for p in ("active", "dormant", "attacker", "bulk", "over"):
            s.create_or_update_person(p)
        for p in ("active", "dormant", "attacker", "bulk"):
            s.assign_role(p, "org", "d1", "reader")
        s.assign_role("over", "org", "d1", "data_steward")
        t0 = as_of - timedelta(days=30)
        for day in range(30):  # normal readers: ~5 reads a day
            for actor in ("active", "attacker", "bulk"):
                for k in range(5):
                    audit.emit(actor=actor, actor_type="person", action="record:read", outcome="allow",
                               reason="authorized", organization="org", department="d1",
                               occurred_at=(t0 + timedelta(days=day, minutes=k)).isoformat())
        for k in range(40):  # one day of unusual volume
            audit.emit(actor="bulk", actor_type="person", action="record:read", outcome="allow", reason="authorized",
                       organization="org", department="d1", occurred_at=(as_of - timedelta(days=2, minutes=-k)).isoformat())
        for k in range(6):  # failed sign-in burst
            audit.emit(actor="attacker", actor_type="person", action="auth:login", outcome="deny", reason="bad_password",
                       occurred_at=(as_of - timedelta(days=1, minutes=-k)).isoformat())
        for dept in ("d2", "d3", "d4"):  # probing other departments
            audit.emit(actor="attacker", actor_type="person", action="record:read", outcome="deny",
                       reason="department_scope_mismatch", organization="org", department=dept,
                       occurred_at=(as_of - timedelta(hours=5)).isoformat())
        for k in range(3):  # 'over' uses read but never write/export
            audit.emit(actor="over", actor_type="person", action="record:read", outcome="allow", reason="authorized",
                       organization="org", department="d1", occurred_at=(as_of - timedelta(days=3 + k)).isoformat())
        findings = run_rules(audit.list_events(), memberships_from_db(db), s.policy.model, as_of)
        got = {(f.rule_id, f.subject) for f in findings}
        expected = {("A3-02", "dormant"), ("A3-03", "attacker"), ("A3-04", "attacker"), ("A3-05", "bulk"),
                    ("A3-01", "over")}
        self.assertTrue(expected <= got, got)
        self.assertNotIn(("A3-01", "dormant"), got)  # dormant accounts are reported once, by A3-02
        scores = evaluate(findings, expected)
        self.assertEqual(scores["A3-01"]["precision"], 1.0)
        self.assertEqual(scores["A3-03"]["recall"], 1.0)
        self.assertTrue(all(f.human_review for f in findings))
        db.close()


class B1ReleaseGate(unittest.TestCase):
    def manifest(self):
        return {"release": "1.0.0", "ticket": "CHG-101", "author": "dev-a", "ai_assisted": False,
                "changed_files": ["src/app/views.py"],
                "gates": {"unit_tests": "pass", "authorization_negative_tests": "pass",
                          "static_analysis": {"status": "pass", "critical": 0},
                          "dependency_scan": {"status": "pass", "critical": 0},
                          "secret_scan": {"status": "pass", "findings": 0}},
                "sbom": "sbom.cdx.json", "artifact": {"sha256": "a" * 64, "signature": "sig.bundle"},
                "approvals": [{"by": "rm-1", "role": "release_manager"}]}

    def test_complete_manifest_approved(self):
        self.assertTrue(evaluate_release(self.manifest())["approved"])

    def test_protected_change_needs_security_approval(self):
        m = self.manifest()
        m["changed_files"].append("src/samgf/policies/reference-policy.json")
        self.assertFalse(evaluate_release(m)["approved"])
        m["approvals"].append({"by": "sec-1", "role": "security_officer"})
        self.assertTrue(evaluate_release(m)["approved"])

    def test_self_approval_and_critical_findings_block(self):
        m = self.manifest()
        m["approvals"] = [{"by": "dev-a", "role": "release_manager"}]
        m["gates"]["dependency_scan"]["critical"] = 1
        result = evaluate_release(m)
        self.assertFalse(result["approved"])
        self.assertTrue(any("SOD-2" in f for f in result["failures"]))
        self.assertTrue(any("dependency_scan" in f for f in result["failures"]))

    def test_artifact_digest_checked_against_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.whl"
            p.write_bytes(b"artifact")
            m = self.manifest()
            self.assertFalse(evaluate_release(m, artifact_path=str(p))["approved"])
            import hashlib
            m["artifact"]["sha256"] = hashlib.sha256(b"artifact").hexdigest()
            self.assertTrue(evaluate_release(m, artifact_path=str(p))["approved"])


class B2Drift(unittest.TestCase):
    def test_drift_and_reproducibility(self):
        db = Database()
        ledger = ReleaseLedger(db, AuditTrail(db))
        cfg = {"db": {"pool": 10}, "feature": {"export": False}}
        ledger.record("1.0.0", cfg, "b" * 64, "CHG-1", "rm-1")
        self.assertFalse(ledger.detect_drift("1.0.0", cfg)["drift"])
        drifted = ledger.detect_drift("1.0.0", {"db": {"pool": 50}, "feature": {"export": False}, "debug": True})
        self.assertTrue(drifted["drift"])
        self.assertEqual(drifted["changed"], ["db.pool"])
        self.assertEqual(drifted["added"], ["debug"])
        self.assertTrue(ledger.verify_reproducible("1.0.0", dict(cfg), "b" * 64)["reproducible"])
        self.assertFalse(ledger.verify_reproducible("1.0.0", cfg, "c" * 64)["reproducible"])
        self.assertEqual(config_hash({"a": 1, "b": 2}), config_hash({"b": 2, "a": 1}))
        with self.assertRaises(ValueError):
            ledger.record("1.0.1", cfg, "b" * 64, "", "rm-1")
        db.close()


class B3GovernedAI(unittest.TestCase):
    def test_screen_and_redact(self):
        text = ('lookup MRN: 1234567 for jane.doe@example.org, ssn 123-45-6789, '
                'api_key = "abcd1234secret", card 4111 1111 1111 1111')
        kinds = {f["type"] for f in screen(text)}
        self.assertTrue({"record_number", "email", "us_ssn", "credential_assignment", "card_number"} <= kinds, kinds)
        clean, _ = redact(text)
        self.assertNotIn("123-45-6789", clean)
        self.assertNotIn("jane.doe", clean)

    def test_non_luhn_number_not_flagged_as_card(self):
        self.assertFalse(any(f["type"] == "card_number" for f in screen("order 1234 5678 9012 3456")))

    def test_model_approval_by_data_level(self):
        reg = ModelRegistry([ApprovedModel("local-code-model", 3, "local"), ApprovedModel("public-chat", 1, "public")])
        self.assertFalse(prepare_prompt("x", "public-chat", 2, reg)["send"])
        self.assertFalse(prepare_prompt("x", "unknown", 1, reg)["send"])
        ok = prepare_prompt("email a@b.co", "local-code-model", 3, reg)
        self.assertTrue(ok["send"])
        self.assertIn("[REDACTED:email]", ok["prompt"])

    def test_ai_change_requires_independent_human_review(self):
        self.assertFalse(review_requirement({"ai_assisted": True, "author": "a", "reviewers": ["a"]})["mergeable"])
        self.assertTrue(review_requirement({"ai_assisted": True, "author": "a", "reviewers": ["b"]})["mergeable"])


class C1Workflow(unittest.TestCase):
    def setUp(self):
        self.db = Database()
        self.s = GovernanceService(self.db)
        for p, role in (("req", "requester"), ("rev", "reviewer"), ("app", "approver")):
            self.s.create_or_update_person(p)
            self.s.assign_role(p, "org", "d1", role)
        self.s.assign_role("req", "org", "d1", "approver")  # same person also holds approver: SOD must stop it
        self.engine = WorkflowEngine(self.db, load_template("document-approval"), self.s.policy, self.s.audit)

    def tearDown(self):
        self.db.close()

    def test_template_validates(self):
        self.assertEqual(validate_definition(load_template("document-approval"), self.s.policy.model), [])

    def test_routing_sod_document_and_audit(self):
        t0 = datetime(2027, 1, 4, 9, tzinfo=UTC)
        small = self.engine.start(Principal("req", True), "org", "d1",
                                  {"title": "Lab supplies", "requester_unit": "unit-a", "amount": 900}, at=t0.isoformat())
        self.assertEqual(self.engine.status(small)["current_step"], "approve")  # no review below threshold
        with self.assertRaises(PermissionError):
            self.engine.act(small, Principal("req", True), at=(t0 + timedelta(hours=1)).isoformat())
        done = self.engine.act(small, Principal("app", True), at=(t0 + timedelta(hours=3)).isoformat())
        self.assertEqual(done["status"], "approved")
        self.assertIn("Lab supplies", done["document"])
        self.assertAlmostEqual(self.engine.cycle_time_hours(small), 3.0)
        big = self.engine.start(Principal("req", True), "org", "d1",
                                {"title": "Server", "requester_unit": "unit-a", "amount": 25000})
        self.assertEqual(self.engine.status(big)["current_step"], "review")
        self.assertEqual(self.engine.act(big, Principal("rev", True), "reject")["status"], "rejected")
        reasons = [e["reason"] for e in self.s.audit.list_events() if e["source_module"] == "workflow:document-approval"]
        self.assertIn("separation_of_duties", reasons)

    def test_invalid_definitions_rejected(self):
        bad = load_template("document-approval")
        bad["steps"][1]["role"] = "auditor"  # lacks workflow:review
        bad["steps"][3]["template"] = "{salary}"
        errors = validate_definition(bad, self.s.policy.model)
        self.assertTrue(any("lacks permission" in e for e in errors))
        self.assertTrue(any("undeclared fields" in e for e in errors))
        with self.assertRaises(WorkflowError):
            WorkflowEngine(self.db, bad, self.s.policy, self.s.audit)


class D1Inventory(unittest.TestCase):
    def test_permission_logic_and_dependencies(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "legacy_app").mkdir()
            (root / "legacy_app" / "views.py").write_text("if user.role == 'admin':\n    pass\n")
            (root / "modern_app").mkdir()
            (root / "modern_app" / "views.py").write_text("decision = policy.evaluate(request)\n")
            inv = scan_permission_logic(root)
        self.assertEqual(inv["with_separate_permission_logic"], ["legacy_app"])
        self.assertEqual(inv["total"], 2)
        fp = dependency_footprint("oldlib==1.0\nweb==2.1\nok==3.0\n",
                                  {"oldlib": {"status": "unsupported"}, "web": {"status": "supported", "min_supported": "3.0"},
                                   "ok": {"status": "supported"}})
        self.assertEqual(fp["count"], 2)


if __name__ == "__main__":
    unittest.main()
