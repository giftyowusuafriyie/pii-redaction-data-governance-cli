import unittest
from pathlib import Path

from src.policy import GovernancePolicy
from src.redactor import redact_rows
from src.scanner import scan_rows


class TestGovernanceCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = GovernancePolicy.load(Path("policies/default_policy.json"))
        self.rows = [
            {
                "customer_id": "101",
                "full_name": "Ama Mensah",
                "email": "ama.mensah@example.com",
                "phone": "+233244112233",
                "national_id": "GHA-123456789-0",
                "card_number": "4111222233334444",
                "region": "Greater Accra",
            }
        ]

    def test_scanner_detects_pii_categories(self) -> None:
        findings = scan_rows(self.rows)
        categories = {f.category for f in findings}
        self.assertIn("email", categories)
        self.assertIn("national_id", categories)

    def test_redactor_applies_drop_hash_and_mask(self) -> None:
        redacted, counts = redact_rows(self.rows, self.policy, salt="test-salt")
        row = redacted[0]
        self.assertNotIn("card_number", row)
        self.assertTrue(row["national_id"].startswith("sha256:"))
        self.assertTrue(row["email"].startswith("a***@"))
        self.assertEqual(counts["drop"], 1)


if __name__ == "__main__":
    unittest.main()
    