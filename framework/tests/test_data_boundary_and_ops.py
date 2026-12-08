"""A1 field-level access (minimum disclosure) and operations triage (supporting module)."""
import unittest

from samgf.models import Principal
from samgf.ops import MAX_SUMMARY, incident_report, triage_log
from samgf.rolemodel import RoleModel, validate_policy
from samgf.service import AccessDenied, GovernanceService
from samgf.storage import Database

ORG, DEPT = "org-a", "dept-a"
RECORD = {"record_ref": "SR-0001", "status": "open", "assigned_unit": "dept-a",
          "contact_details": "synthetic contact", "billing_details": "synthetic billing", "notes": "synthetic note"}


class A1FieldAccess(unittest.TestCase):
    def setUp(self):
        self.db = Database()
        self.s = GovernanceService(self.db)
        for p, role in (("reader-1", "reader"), ("editor-1", "editor"), ("steward-1", "data_steward")):
            self.s.create_or_update_person(p)
            self.s.assign_role(p, ORG, DEPT, role)
        self.s.insert_synthetic_record("sr-1", ORG, DEPT, RECORD, data_level=2, record_type="service_record")
        self.s.insert_synthetic_record("plain-1", ORG, DEPT, {"a": 1, "b": 2}, data_level=2)

    def tearDown(self):
        self.db.close()

    def read(self, who, rid="sr-1"):
        return self.s.get_record(Principal(who, True), rid, DEPT)["data"]

    def test_each_role_sees_only_its_fields(self):
        self.assertEqual(sorted(self.read("reader-1")), ["assigned_unit", "record_ref", "status"])
        self.assertEqual(sorted(self.read("editor-1")), ["assigned_unit", "contact_details", "record_ref", "status"])
        self.assertEqual(self.read("steward-1"), RECORD)

    def test_audit_names_released_and_withheld_fields_not_values(self):
        self.read("reader-1")
        reason = self.s.audit.list_events()[-1]["reason"]
        self.assertIn("fields_released=assigned_unit,record_ref,status", reason)
        self.assertIn("fields_withheld=billing_details,contact_details,notes", reason)
        self.assertNotIn("synthetic billing", reason)
        self.assertTrue(self.s.audit.verify_chain()["intact"])

    def test_ai_agent_sees_no_more_than_its_user_and_its_own_list(self):
        agent = Principal("code-review-assistant", True, kind="ai_agent", on_behalf_of="editor-1")
        self.assertEqual(sorted(self.s.get_record(agent, "sr-1", DEPT)["data"]), ["record_ref", "status"])

    def test_record_without_declared_type_is_returned_whole_and_denials_unchanged(self):
        self.assertEqual(self.read("reader-1", "plain-1"), {"a": 1, "b": 2})
        with self.assertRaises(AccessDenied):
            self.s.get_record(Principal("reader-1", True), "sr-1", "other-dept")

    def test_invalid_field_rules_rejected(self):
        raw = RoleModel.reference()
        bad = {"policy_id": "p", "version": "1", "data_levels": {"1": "public"}, "permissions": {"record:read": "x"},
               "roles": {"reader": {"permissions": ["record:read"], "max_data_level": 1}},
               "field_access": {"t": {"ghost": ["a"]}, "u": {"reader": "a"}}}
        errors = validate_policy(bad)
        self.assertTrue(any("unknown role or agent 'ghost'" in e for e in errors))
        self.assertTrue(any("must be a list of field names" in e for e in errors))
        self.assertIn("service_record", raw.field_access)


class OpsTriage(unittest.TestCase):
    LOG = ["INFO nightly job completed",
           "ERROR template render failed for DOC-1",
           "ERROR 503 timeout calling the claims service",
           "WARN 403 authorization denied for user-7; contact ops@example.invalid",
           "ERROR job failed; request logged with Bearer synthetic-token-0001 " + "x" * 300]

    def test_ordered_by_severity_and_routed(self):
        got = [(i.line, i.category, i.queue) for i in triage_log(self.LOG)]
        self.assertEqual(got, [(4, "access", "access-governance"), (3, "availability", "operations"),
                               (2, "general", "application-developers"), (5, "general", "application-developers")])

    def test_summaries_redacted_shortened_and_left_for_a_person(self):
        report = incident_report(self.LOG)
        text = " ".join(i["summary"] for i in report["items"])
        self.assertNotIn("ops@example.invalid", text)
        self.assertNotIn("synthetic-token-0001", text)
        self.assertEqual(report["redactions"], 2)
        self.assertTrue(all(len(i["summary"]) <= MAX_SUMMARY for i in report["items"]))
        self.assertTrue(all(i["human_review"] and i["remediation"] == "requires_human_approval"
                            for i in report["items"]))
        self.assertFalse(report["automatic_remediation"])


if __name__ == "__main__":
    unittest.main()
