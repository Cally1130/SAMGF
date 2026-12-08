"""Deliverable B3 tooling: the governed AI code-review path (samgf.aireview)."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from samgf.aigov import ApprovedModel, ModelRegistry
from samgf.aireview import (GovernedAIReview, LocalHTTPModel, OfflineRuleReviewer, RefactorRequest, ReviewRequest,
                           ai_usage_for_change, refactoring_metrics)
from samgf.audit import validate_event
from samgf.models import Principal
from samgf.release import evaluate_release
from samgf.service import GovernanceService
from samgf.storage import Database

ORG, DEPT = "org-a", "dept-a"
SECRET = 'api_key = "synthetic-not-a-real-key-0001"'
CODE = ("def view(request):\n"
        "    if request.user.is_authenticated:\n"
        "        # contact frontdesk@example.invalid or 555-555-0100\n"
        f"        {SECRET}\n"
        "        return load(request.id)\n")


class FailingConnector:
    name = "failing-model"

    def review(self, files):
        raise RuntimeError("model unavailable")


def manifest(ai_assisted=True, approvals=None):
    return {"release": "2.0.0", "ticket": "CHG-200", "author": "dev-a", "ai_assisted": ai_assisted,
            "changed_files": ["src/app/views.py"],
            "gates": {"unit_tests": "pass", "authorization_negative_tests": "pass",
                      "static_analysis": {"status": "pass", "critical": 0},
                      "dependency_scan": {"status": "pass", "critical": 0},
                      "secret_scan": {"status": "pass", "findings": 0}},
            "sbom": "sbom.cdx.json", "artifact": {"sha256": "b" * 64, "signature": "sig.bundle"},
            "approvals": approvals if approvals is not None else [{"by": "rm-1", "role": "release_manager"}]}


class B3GovernedAIReview(unittest.TestCase):
    def setUp(self):
        self.db = Database()
        self.s = GovernanceService(self.db)
        for p, role in (("dev-a", "developer"), ("reader-b", "reader"), ("dev-c", "developer")):
            self.s.create_or_update_person(p)
            self.s.assign_role(p, ORG, DEPT, role)
        self.s.create_or_update_person("dev-c", active=False)
        registry = ModelRegistry([ApprovedModel("offline-rule-reviewer", 2, "local"),
                                  ApprovedModel("public-model", 1, "public"),
                                  ApprovedModel("failing-model", 2, "local")])
        self.gw = GovernedAIReview(self.s.policy, self.s.audit, registry, [OfflineRuleReviewer(), FailingConnector()])

    def tearDown(self):
        self.db.close()

    def req(self, level=2, model="offline-rule-reviewer"):
        return ReviewRequest("CHG-200", ORG, DEPT, level, {"src/app/views.py": CODE}, model)

    def test_review_redacts_audits_and_is_advisory(self):
        out = self.gw.review(Principal("dev-a", True), self.req())
        self.assertEqual(out["status"], "completed")
        sent = out["sent"]["src/app/views.py"]
        for leaked in ("frontdesk@example.invalid", "555-555-0100", SECRET):
            self.assertNotIn(leaked, sent)
        self.assertEqual(out["usage"]["redactions"], {"credential_assignment": 1, "email": 1, "us_phone": 1})
        self.assertTrue(out["suggestions"] and all(s["advisory"] for s in out["suggestions"]))
        event = self.s.audit.export_events()[-1]
        self.assertEqual((event["actor"]["type"], event["actor"]["on_behalf_of"], event["outcome"]),
                         ("ai_agent", "dev-a", "allow"))
        self.assertEqual(validate_event(event), [])
        self.assertTrue(self.s.audit.verify_chain()["intact"])
        # neither the code nor the model output is written to the audit trail
        dump = json.dumps(self.s.audit.list_events())
        self.assertNotIn("synthetic-not-a-real-key", dump)
        self.assertNotIn("department-scoped", dump)

    def test_requester_without_developer_role_refused(self):
        out = self.gw.review(Principal("reader-b", True), self.req())
        self.assertEqual((out["status"], out["reason"]), ("refused", "agent_scope_exceeded"))
        self.assertEqual(self.s.audit.list_events()[-1]["outcome"], "deny")

    def test_inactive_developer_refused(self):
        out = self.gw.review(Principal("dev-c", False), self.req())
        self.assertEqual((out["status"], out["reason"]), ("refused", "agent_without_active_delegator"))

    def test_repository_above_agent_level_refused(self):
        out = self.gw.review(Principal("dev-a", True), self.req(level=3))
        self.assertEqual((out["status"], out["reason"]), ("refused", "agent_scope_exceeded"))

    def test_model_must_be_approved_for_data_level(self):
        self.assertEqual(self.gw.review(Principal("dev-a", True), self.req(model="unknown"))["reason"],
                         "model_not_approved")
        self.assertEqual(self.gw.review(Principal("dev-a", True), self.req(model="public-model"))["reason"],
                         "data_level_exceeds_model_approval")

    def test_model_failure_audited_and_nothing_applied(self):
        out = self.gw.review(Principal("dev-a", True), self.req(model="failing-model"))
        self.assertEqual((out["status"], out["suggestions"]), ("error", []))
        self.assertEqual(self.s.audit.list_events()[-1]["outcome"], "error")

    def test_release_gate_uses_recorded_ai_usage(self):
        self.gw.review(Principal("dev-a", True), self.req())
        usage = ai_usage_for_change(self.s.audit, "CHG-200")
        self.assertEqual(len(usage), 1)
        undeclared = evaluate_release(manifest(ai_assisted=False), ai_usage=usage)
        self.assertFalse(undeclared["approved"])
        self.assertTrue(any("does not declare" in f for f in undeclared["failures"]))
        # approval by the developer who used the AI tool is not independent review
        by_user = evaluate_release(manifest(approvals=[{"by": "dev-a", "role": "release_manager"}]), ai_usage=usage)
        self.assertFalse(by_user["approved"])
        self.assertTrue(evaluate_release(manifest(), ai_usage=usage)["approved"])
        self.assertFalse(evaluate_release(manifest(), ai_usage=[dict(usage[0], change_id="CHG-999")])["approved"])

    def test_local_http_model_loopback_only_and_receives_redacted_code(self):
        with self.assertRaises(ValueError):
            LocalHTTPModel("m", "https://models.example.com/api", "x")
        received = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                received.update(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                body = json.dumps({"response": "Add a department authorization check."}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            local = LocalHTTPModel("local-model", f"http://127.0.0.1:{server.server_port}/api/generate", "x")
            registry = ModelRegistry([ApprovedModel("local-model", 2, "local")])
            gw = GovernedAIReview(self.s.policy, self.s.audit, registry, [local])
            out = gw.review(Principal("dev-a", True), self.req(model="local-model"))
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(out["status"], "completed")
        self.assertIn("department authorization", out["suggestions"][0]["message"])
        self.assertNotIn(SECRET, received["prompt"])
        self.assertIn("[REDACTED:credential_assignment]", received["prompt"])


class FakeRefactorer:
    """Returns whatever proposal the test sets, to check what the gateway accepts."""
    name = "fake-refactorer"

    def __init__(self):
        self.proposal, self.seen = None, None

    def review(self, files):
        return []

    def refactor(self, files, instruction):
        self.seen = files
        return self.proposal(files) if callable(self.proposal) else self.proposal


class B3GovernedAIRefactor(unittest.TestCase):
    def setUp(self):
        self.db = Database()
        self.s = GovernanceService(self.db)
        for p, role in (("dev-a", "developer"), ("dev-b", "developer"), ("reader-b", "reader")):
            self.s.create_or_update_person(p)
            self.s.assign_role(p, ORG, DEPT, role)
        self.fake = FakeRefactorer()
        registry = ModelRegistry([ApprovedModel("offline-rule-reviewer", 2, "local"),
                                  ApprovedModel("fake-refactorer", 2, "local")])
        self.gw = GovernedAIReview(self.s.policy, self.s.audit, registry, [OfflineRuleReviewer(), self.fake])

    def tearDown(self):
        self.db.close()

    def req(self, model="offline-rule-reviewer", level=2):
        return RefactorRequest("CHG-300", ORG, DEPT, level, {"src/app/views.py": CODE}, model)

    def test_proposal_held_then_accepted_and_restored(self):
        out = self.gw.propose_refactor(Principal("dev-a", True), self.req())
        self.assertEqual(out["status"], "pending_human_decision")
        sent = out["sent"]["src/app/views.py"]
        for leaked in ("frontdesk@example.invalid", "555-555-0100", SECRET):
            self.assertNotIn(leaked, sent)
        self.assertIn("[REDACTED:credential_assignment:1]", sent)
        self.assertIn("+        require_department_role(request.user)", out["diff"])
        decided = self.gw.decide(out["proposal_id"], Principal("dev-a", True), accept=True)
        self.assertEqual(decided["status"], "accepted")
        after = decided["files"]["src/app/views.py"]
        self.assertIn(SECRET, after)                    # restored only in the accepted text
        self.assertIn("require_department_role", after)
        events = self.s.audit.list_events()
        self.assertEqual([(e["actor_type"], e["outcome"], e["reason"].split(";")[-1].strip()) for e in events[-2:]],
                         [("ai_agent", "allow", "pending_human_decision"), ("person", "info", "human_accepted")])
        self.assertNotIn("synthetic-not-a-real-key", json.dumps(events))
        with self.assertRaises(ValueError):
            self.gw.decide(out["proposal_id"], Principal("dev-a", True), accept=True)

    def test_rejected_proposal_returns_nothing(self):
        out = self.gw.propose_refactor(Principal("dev-a", True), self.req())
        self.assertEqual(self.gw.decide(out["proposal_id"], Principal("dev-b", True), accept=False)["files"], {})

    def test_only_developers_may_request_or_decide(self):
        self.assertEqual(self.gw.propose_refactor(Principal("reader-b", True), self.req())["reason"],
                         "agent_scope_exceeded")
        out = self.gw.propose_refactor(Principal("dev-a", True), self.req())
        refused = self.gw.decide(out["proposal_id"], Principal("reader-b", True), accept=True)
        self.assertEqual((refused["status"], refused["files"]), ("refused", {}))
        self.assertEqual(self.gw.propose_refactor(Principal("dev-a", True), self.req(level=3))["reason"],
                         "agent_scope_exceeded")

    def test_unsafe_proposals_refused(self):
        cases = {
            "proposal_invented_or_duplicated_placeholders":
                lambda f: {"src/app/views.py": f["src/app/views.py"] + "\n# [REDACTED:email:9]"},
            "proposal_contains_protected_data_or_secrets":
                lambda f: {"src/app/views.py": f["src/app/views.py"] + '\npassword = "hunter2-synthetic"'},
            "proposal_outside_requested_files": lambda f: {"src/other.py": "x = 1"},
        }
        for reason, proposal in cases.items():
            self.fake.proposal = proposal
            out = self.gw.propose_refactor(Principal("dev-a", True), self.req(model="fake-refactorer"))
            self.assertEqual((out["status"], out["reason"]), ("refused", reason))
            self.assertEqual(self.s.audit.list_events()[-1]["outcome"], "deny")

    def test_release_gate_counts_refactoring_as_ai_use(self):
        out = self.gw.propose_refactor(Principal("dev-a", True), self.req())
        self.gw.decide(out["proposal_id"], Principal("dev-a", True), accept=True)
        usage = ai_usage_for_change(self.s.audit, "CHG-300")
        self.assertEqual([u["kind"] for u in usage], ["refactor"])
        m = dict(manifest(), ticket="CHG-300", author="dev-a")
        self.assertFalse(evaluate_release(dict(m, ai_assisted=False), ai_usage=usage)["approved"])
        self.assertTrue(evaluate_release(m, ai_usage=usage)["approved"])

    def test_local_http_model_refactor_parses_fenced_file(self):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                prompt = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["prompt"]
                code = prompt.split("--- src/app/views.py\n", 1)[1]
                body = json.dumps({"response": "```python\n# reviewed\n" + code + "```"}).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            local = LocalHTTPModel("local-model", f"http://127.0.0.1:{server.server_port}/api/generate", "x")
            gw = GovernedAIReview(self.s.policy, self.s.audit, ModelRegistry([ApprovedModel("local-model", 2, "local")]),
                                  [local])
            out = gw.propose_refactor(Principal("dev-a", True), self.req(model="local-model"))
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(out["status"], "pending_human_decision")
        self.assertIn("+# reviewed", out["diff"])


class B3RefactoringMetrics(unittest.TestCase):
    """Measures for the Years 1-2 milestone "embed LLM-assisted refactoring tools" (target 13)."""

    def setUp(self):
        self.db = Database()
        self.s = GovernanceService(self.db)
        self.s.create_or_update_person("dev-a")
        self.s.assign_role("dev-a", ORG, DEPT, "developer")
        self.fake = FakeRefactorer()
        registry = ModelRegistry([ApprovedModel("offline-rule-reviewer", 2, "local"),
                                  ApprovedModel("fake-refactorer", 2, "local")])
        self.gw = GovernedAIReview(self.s.policy, self.s.audit, registry, [OfflineRuleReviewer(), self.fake])
        self.dev = Principal("dev-a", True)

    def tearDown(self):
        self.db.close()

    def propose(self, change, model="offline-rule-reviewer"):
        return self.gw.propose_refactor(self.dev, RefactorRequest(change, ORG, DEPT, 2, {f"{change}.py": CODE}, model))

    def test_coverage_counts_only_changes_through_the_path_and_decided(self):
        accepted = self.propose("CHG-1")
        self.gw.decide(accepted["proposal_id"], self.dev, accept=True)
        rejected = self.propose("CHG-2")
        self.gw.decide(rejected["proposal_id"], self.dev, accept=False)
        self.fake.proposal = lambda files: {p: t + '\npassword = "synthetic-not-real-9"\n' for p, t in files.items()}
        self.assertEqual(self.propose("CHG-3", "fake-refactorer")["status"], "refused")
        self.propose("CHG-4")                                   # held, no decision yet
        m = refactoring_metrics(self.s.audit, ["CHG-1", "CHG-2", "CHG-3", "CHG-4", "CHG-5"])  # CHG-5: outside path
        self.assertEqual((m["ai_assisted_changes"], m["governed_changes"]), (5, 3))
        self.assertEqual(m["governance_coverage_pct"], 60.0)
        self.assertEqual(m["ungoverned_changes"], ["CHG-4", "CHG-5"])
        self.assertEqual((m["proposals_held"], m["accepted"], m["rejected"], m["awaiting_decision"]), (3, 1, 1, 1))
        self.assertEqual(m["refusal_reasons"], {"proposal_contains_protected_data_or_secrets": 1})
        self.assertEqual(m["acceptance_rate_pct"], 50.0)

    def test_effect_counts_findings_fixed_by_accepted_proposals(self):
        before = {"a.py": CODE, "b.py": CODE}
        out = self.propose("CHG-1")
        files = self.gw.decide(out["proposal_id"], self.dev, accept=True)["files"]
        after = {"a.py": files["CHG-1.py"], "b.py": CODE}
        m = refactoring_metrics(self.s.audit, ["CHG-1"], before, after)
        self.assertEqual((m["findings_before"], m["findings_after"], m["findings_fixed"]), (2, 1, 1))
        self.assertEqual(m["governance_coverage_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
