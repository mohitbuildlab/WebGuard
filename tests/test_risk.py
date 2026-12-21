import unittest
from webguard.risk import make_finding

class RiskTests(unittest.TestCase):
    def test_finding_shape_and_score(self):
        item = make_finding("Test", "Test", "High", "http://localhost", "desc", "evidence", "fix")
        self.assertEqual(item["severity"], "High")
        self.assertEqual(item["score"], 8.0)

if __name__ == "__main__":
    unittest.main()
