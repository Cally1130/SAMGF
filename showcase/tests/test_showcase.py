import unittest

from samgf.rolemodel import RoleModel
from samgf.workflow import validate_definition
from samgf_showcase.scenario import compute
from samgf_showcase.workflows import load_showcase_workflow

EXPECTED = {1: (8, 6), 2: (32, 24), 3: (14, 6), 4: (10, 3), 5: (19, 35), 6: (1000, 877), 7: (27.5, 10.8),
            8: (32, 24), 9: (0, 100), 10: (48, 40), 11: (0, 100), 12: (3.0, 0.0), 13: (0, 100)}


class ShowcaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = compute()

    def test_dental_workflow_valid_against_framework_policy(self):
        self.assertEqual(validate_definition(load_showcase_workflow("dental-supply-approval"),
                                             RoleModel.reference()), [])

    def test_results_reproducible_from_seed(self):
        got = {t["id"]: (t["baseline"], t["after"]) for t in self.data["targets"]}
        self.assertEqual(got, EXPECTED)

    def test_release_gate_ran_on_showcase_manifest(self):
        t3 = next(t for t in self.data["targets"] if t["id"] == 3)
        self.assertIn("approved the complete example manifest", t3["mechanism"])
        self.assertIn("blocked the same manifest", t3["mechanism"])

    def test_b3_governed_ai_review(self):
        b3 = self.data["b3_demonstration"]
        self.assertEqual([r["status"] for r in b3["requests"]], ["completed", "refused", "refused", "refused"])
        self.assertEqual([g["approved"] for g in b3["release_gate"]], [True, False, False])
        for leaked in ("frontdesk@example.invalid", "555-555-0100", "synthetic-reminder-key-000"):
            self.assertNotIn(leaked, b3["code_sent_to_model"])
        self.assertTrue(b3["audit"]["chain_intact"])
        rf = b3["refactor"]
        self.assertEqual((rf["status"], rf["non_developer_decision"], rf["decision"]),
                         ("pending_human_decision", "refused", "accepted"))
        self.assertFalse(rf["model_saw_key"])
        self.assertTrue(rf["accepted_text_has_check"])
        self.assertEqual(b3["ai_use_recorded_for_change"], ["review", "refactor"])
        self.assertFalse(b3["audit"]["code_or_output_in_audit"])

    def test_target_13_governed_ai_refactoring(self):
        t13 = next(t for t in self.data["targets"] if t["id"] == 13)
        self.assertEqual(t13["effect"], {"findings_before": 8, "findings_after": 2, "findings_fixed": 6})
        p = t13["proposals"]
        self.assertEqual((p["proposals_held"], p["accepted"], p["rejected"], p["refused_by_path"]), (7, 6, 1, 1))
        self.assertEqual(p["refusal_reasons"], {"proposal_contains_protected_data_or_secrets": 1})
        self.assertIn("hash chain verified intact", t13["mechanism"])

    def test_no_real_patient_data(self):
        self.assertTrue(self.data["synthetic"])
        self.assertFalse(self.data["contains_real_patient_data"])


if __name__ == "__main__":
    unittest.main()
