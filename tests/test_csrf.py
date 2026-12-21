
import unittest

from app import app


class TestCSRFProtection(unittest.TestCase):

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_scan_page_loads(self):
        response = self.client.get("/scan")
        self.assertEqual(response.status_code, 200)

    def test_csrf_token_present(self):
        response = self.client.get("/scan")
        self.assertIn(b'name="csrf_token"', response.data)

    def test_post_without_csrf_token_is_blocked(self):
        response = self.client.post(
            "/scan",
            data={"target": "http://127.0.0.1:5000"}
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
