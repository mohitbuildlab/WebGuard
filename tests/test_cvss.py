import unittest
from webguard.cvss import calculate_cvss31

class CVSS31Tests(unittest.TestCase):
    def test_known_critical_vector(self):
        result = calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(result["base_score"], 9.8)
        self.assertEqual(result["severity"], "Critical")
    def test_invalid_vector(self):
        with self.assertRaises(ValueError):
            calculate_cvss31("not-a-vector")

if __name__ == "__main__":
    unittest.main()
