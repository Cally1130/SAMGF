import unittest

from crgf.rolemodel import RoleModel
from crgf.workflow import validate_definition
from crgf_showcase.scenario import compute
from crgf_showcase.workflows import load_showcase_workflow

EXPECTED = {1: (8, 6), 2: (32, 24), 3: (14, 6), 4: (10, 3), 5: (19, 35), 6: (1000, 877), 7: (27.5, 10.8),
            8: (32, 24), 9: (0, 100)}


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

    def test_no_real_patient_data(self):
        self.assertTrue(self.data["synthetic"])
        self.assertFalse(self.data["contains_real_patient_data"])


if __name__ == "__main__":
    unittest.main()
