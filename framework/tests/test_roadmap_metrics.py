"""Exhibit 7 Years 1-2 metrics added in v0.3.0: vulnerability backlog (D1) and workflow visibility (C1)."""
import unittest

from samgf.inventory import vulnerability_backlog
from samgf.models import Principal
from samgf.service import GovernanceService
from samgf.storage import Database
from samgf.workflow import WorkflowEngine, load_template


class D1VulnerabilityBacklog(unittest.TestCase):
    def test_counts_open_and_fixable_from_pip_audit_report(self):
        report = {"dependencies": [
            {"name": "oldlib", "version": "1.0", "vulns": [{"id": "SYN-1", "fix_versions": ["1.2"]},
                                                           {"id": "SYN-2", "fix_versions": []}]},
            {"name": "safe", "version": "2.0", "vulns": []},
            {"name": "parser", "version": "0.9", "vulns": [{"id": "SYN-3", "fix_versions": ["1.0"]}]}]}
        b = vulnerability_backlog(report)
        self.assertEqual((b["open"], b["fixable"], b["no_fix_available"], b["packages_affected"]), (3, 2, 1, 2))

    def test_accepts_bare_list_and_empty(self):
        self.assertEqual(vulnerability_backlog([{"name": "a", "version": "1", "vulns": [{"id": "X"}]}])["open"], 1)
        self.assertEqual(vulnerability_backlog({})["open"], 0)


class C1WorkflowVisibility(unittest.TestCase):
    def test_report_shows_where_each_request_is_and_who_it_waits_on(self):
        db = Database()
        s = GovernanceService(db)
        for p, role in (("req", "requester"), ("rev", "reviewer"), ("app", "approver")):
            s.create_or_update_person(p)
            s.assign_role(p, "org", "d1", role)
        engine = WorkflowEngine(db, load_template("document-approval"), s.policy, s.audit)
        big = engine.start(Principal("req", True), "org", "d1", {"title": "a", "requester_unit": "u", "amount": 20000},
                           at="2027-01-01T08:00:00+00:00")
        small = engine.start(Principal("req", True), "org", "d1", {"title": "b", "requester_unit": "u", "amount": 50},
                             at="2027-01-01T08:00:00+00:00")
        engine.act(small, Principal("app", True), at="2027-01-01T10:00:00+00:00")
        rep = engine.visibility_report(as_of="2027-01-02T08:00:00+00:00")
        self.assertEqual((rep["instances"], rep["open"], rep["share_visible_pct"], rep["manual_handoffs"]),
                         (2, 1, 100.0, 0))
        open_item = next(i for i in rep["items"] if i["instance_id"] == big)
        self.assertEqual((open_item["waiting_on_role"], open_item["waiting_hours"]), ("reviewer", 24.0))
        done = next(i for i in rep["items"] if i["instance_id"] == small)
        self.assertEqual(done["routed_handoffs"], 2)   # requester -> approver, approver -> requester
        db.close()


if __name__ == "__main__":
    unittest.main()
