import unittest
from webguard.scope import validate_target

class ScopeTests(unittest.TestCase):
    def test_localhost_allowed(self):
        self.assertEqual(validate_target("http://localhost:3000"), "http://localhost:3000")
    def test_public_host_rejected_by_default(self):
        with self.assertRaises(ValueError):
            validate_target("https://example.com")
    def test_invalid_scheme_rejected(self):
        with self.assertRaises(ValueError):
            validate_target("ftp://localhost")

if __name__ == "__main__":
    unittest.main()
