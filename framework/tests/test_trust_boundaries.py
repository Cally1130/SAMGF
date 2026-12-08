"""Trust boundaries: service-account scope (A1), governed provisioning (A1) and approved migration execution (D1)."""
import inspect
import unittest

from samgf.migration import MergeExecutor, MigrationConflict, plan_merges
from samgf.models import LegacyAccount, Principal, Request
from samgf.policy import PolicyEngine
from samgf.rolemodel import RoleModel, validate_policy
from samgf.service import AccessDenied, GovernanceService
from samgf.storage import Database

ORG, OTHER = "example-org", "other-org"
SVC = Principal("svc-directory-sync", True, kind="service")


class A1ServiceAccountScope(unittest.TestCase):
    def setUp(self):
        self.db = Database()
        self.p = PolicyEngine(self.db)

    def tearDown(self):
        self.db.close()

    def decide(self, org, dept="dept-a", action="identity:provision"):
        return self.p.evaluate(Request(SVC, action, org, dept, dept, "x", 2))

    def test_allowed_only_inside_declared_organization(self):
        self.assertTrue(self.decide(ORG).allowed)
        d = self.decide(OTHER)
        self.assertEqual((d.allowed, d.reason), (False, "service_account_out_of_scope"))

    def test_undeclared_action_refused_even_in_scope(self):
        self.assertEqual(self.decide(ORG, action="record:read").reason, "service_account_not_permitted")

    def test_department_and_resource_scopes(self):
        raw = RoleModel.reference()
        spec = dict(raw.service_accounts["svc-directory-sync"],
                    scopes=[{"organization": ORG, "departments": ["dept-a"], "resource_prefixes": ["acct-"]}])
        model = RoleModel(**{**raw.__dict__, "service_accounts": {"svc-directory-sync": spec}})
        self.assertTrue(model.service_account_in_scope("svc-directory-sync", ORG, "dept-a", "acct-1"))
        self.assertFalse(model.service_account_in_scope("svc-directory-sync", ORG, "dept-b", "acct-1"))
        self.assertFalse(model.service_account_in_scope("svc-directory-sync", ORG, "dept-a", "rec-1"))

    def test_policy_without_scopes_rejected(self):
        bad = {"policy_id": "p", "version": "1", "data_levels": {"1": "public"}, "permissions": {"x:y": "x"},
               "roles": {}, "service_accounts": {"svc": {"permissions": ["x:y"], "max_data_level": 1},
                                                 "svc2": {"permissions": ["x:y"], "max_data_level": 1,
                                                          "scopes": [{"organization": "*", "departments": ["*"]}]}}}
        errors = validate_policy(bad)
        self.assertTrue(any("'svc' must declare at least one scope" in e for e in errors))
        self.assertTrue(any("'svc2' scope must name one organization" in e for e in errors))


class A1TrustedProvisioning(unittest.TestCase):
    def setUp(self):
        self.db = Database()
        self.s = GovernanceService(self.db)
        for p, role in (("sec-1", "security_officer"), ("reader-1", "reader")):
            self.s.create_or_update_person(p)        # bootstrap: trusted setup code
            self.s.assign_role(p, ORG, "dept-a", role)

    def tearDown(self):
        self.db.close()

    def last(self):
        return self.s.audit.list_events()[-1]

    def test_authorized_provisioning_is_audited(self):
        self.s.provision_person(Principal("sec-1", True), "new-1", ORG, "dept-a")
        self.s.provision_membership(SVC, "new-1", ORG, "dept-a", "reader")
        e = self.last()
        self.assertEqual((e["action"], e["outcome"], e["actor"], e["resource_id"]),
                         ("identity:provision", "allow", "svc-directory-sync", "new-1:reader:on"))
        self.assertEqual(self.s.policy.roles_in("new-1", ORG, "dept-a"), ["reader"])

    def test_untrusted_callers_refused_and_audited(self):
        cases = [(Principal("reader-1", True), "role_does_not_permit_action"),
                 (Principal("sec-1", False), "inactive_or_missing_identity"),
                 (Principal("code-review-assistant", True, kind="ai_agent", on_behalf_of="sec-1"),
                  "ai_agent_cannot_provision")]
        for actor, reason in cases:
            with self.assertRaises(AccessDenied):
                self.s.provision_person(actor, "new-2", ORG, "dept-a")
            self.assertEqual((self.last()["outcome"], self.last()["reason"]), ("deny", reason))
        with self.assertRaises(AccessDenied):            # service account outside its organization
            self.s.provision_person(SVC, "new-2", OTHER, "dept-a")
        self.assertEqual(self.last()["reason"], "service_account_out_of_scope")
        self.assertIsNone(self.db.connection.execute("SELECT 1 FROM people WHERE person_key='new-2'").fetchone())

    def test_no_self_provisioning(self):
        with self.assertRaises(AccessDenied):
            self.s.provision_membership(Principal("sec-1", True), "sec-1", ORG, "dept-a", "data_steward")
        self.assertEqual(self.last()["reason"], "self_provisioning_not_allowed")

    def test_bootstrap_methods_are_marked_and_governed_paths_do_not_use_them(self):
        self.assertEqual(set(GovernanceService.BOOTSTRAP_ONLY),
                         {"create_or_update_person", "assign_role", "insert_synthetic_record"})
        for name in ("provision_person", "provision_membership", "grant_role", "_provision"):
            src = inspect.getsource(getattr(GovernanceService, name))
            self.assertNotIn("self.assign_role(", src)
            self.assertNotIn("self.create_or_update_person(", src)


class D1MigrationExecution(unittest.TestCase):
    def setUp(self):
        self.db = Database()
        self.s = GovernanceService(self.db)
        self.s.create_or_update_person("sec-1")
        self.s.assign_role("sec-1", ORG, "it", "security_officer")
        for key, active in (("key-1", True), ("key-2", True), ("key-3", False)):
            self.s.create_or_update_person(key, active)
        self.plan = plan_merges([LegacyAccount("a1", "key-1", "hr", "reader", True),
                                 LegacyAccount("a2", "key-1", "it", "editor", True),
                                 LegacyAccount("b1", "key-2", "hr", "reader", True),
                                 LegacyAccount("c1", "key-3", "hr", "reader", True),
                                 LegacyAccount("d1", "key-9", "hr", "reader", True)])
        self.ex = MergeExecutor(self.s)
        self.sec = Principal("sec-1", True)

    def tearDown(self):
        self.db.close()

    def links(self):
        return dict(self.db.connection.execute("SELECT legacy_id, person_key FROM legacy_links").fetchall())

    def test_approved_batch_links_reconciles_conflicts_and_validates(self):
        self.db.connection.execute("INSERT INTO legacy_links VALUES ('b1','key-1')")   # b1 already linked elsewhere
        self.db.connection.commit()
        r = self.ex.execute(self.plan, self.sec, ORG, "it", ["key-1", "key-2", "key-3", "key-9"],
                            confirmed_roles={"key-1": {"hr": ["reader"]}})
        self.assertEqual(r["executed"], ["key-1"])
        self.assertEqual({c["person_key"]: c["problems"] for c in r["conflicts"]},
                         {"key-2": ["legacy_id_linked_to_other_person:b1"], "key-3": ["person_inactive"],
                          "key-9": ["person_not_in_trusted_identity_source"]})
        self.assertEqual((r["links_created"], r["roles_granted"]), (2, 1))
        self.assertTrue(r["validation"]["valid"])
        self.assertEqual(self.s.policy.roles_in("key-1", ORG, "hr"), ["reader"])
        self.assertEqual(self.s.policy.roles_in("key-1", ORG, "it"), [])     # proposed but not confirmed: not granted
        self.assertEqual(self.s.audit.list_events()[-1]["action"], "identity:migrate")

    def test_rollback_restores_earlier_state(self):
        before = self.links()
        r = self.ex.execute(self.plan, self.sec, ORG, "it", ["key-1"], confirmed_roles={"key-1": {"it": ["editor"]}})
        back = self.ex.rollback(r["batch_id"], self.sec)
        self.assertEqual(back["steps_reversed"], 3)
        self.assertTrue(back["validation"]["valid"])
        self.assertEqual(self.links(), before)
        self.assertEqual(self.s.policy.roles_in("key-1", ORG, "it"), [])
        with self.assertRaises(MigrationConflict):
            self.ex.rollback(r["batch_id"], self.sec)

    def test_unapproved_or_unplanned_changes_refused(self):
        with self.assertRaises(AccessDenied):                     # not a security officer
            self.ex.execute(self.plan, Principal("key-2", True), ORG, "it", ["key-1"])
        with self.assertRaises(AccessDenied):                     # a service account cannot approve
            self.ex.execute(self.plan, SVC, ORG, "it", ["key-1"])
        r = self.ex.execute(self.plan, self.sec, ORG, "it", ["key-1"], confirmed_roles={"key-1": {"hr": ["data_steward"]}})
        self.assertEqual(r["conflicts"][0]["problems"], ["role_not_in_plan:hr:data_steward"])
        self.assertEqual(self.links(), {})
        self.assertEqual(r["not_approved"], ["key-2", "key-3", "key-9"])

    def test_failed_validation_leaves_database_unchanged(self):
        original = MergeExecutor._validate
        MergeExecutor._validate = staticmethod(lambda c, b: {"valid": False, "problems": ["forced"]})
        try:
            with self.assertRaises(MigrationConflict):
                self.ex.execute(self.plan, self.sec, ORG, "it", ["key-1"])
        finally:
            MergeExecutor._validate = staticmethod(original)
        self.assertEqual(self.links(), {})
        self.assertIsNone(self.db.connection.execute("SELECT 1 FROM migration_batches").fetchone())


if __name__ == "__main__":
    unittest.main()
