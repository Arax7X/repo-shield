import base64
import tempfile
import unittest
from pathlib import Path

import repo_shield

# Built from parts so that this file holds no real-looking secret.


def b64(text):
    return base64.b64encode(text.encode()).decode()


def rules(name, text):
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / name).write_text(text + "\n")
        return [f["evidence"].split()[0] for f in repo_shield.scan(Path(folder))["findings"]
                if f["category"] == "secrets"]


class UrlPasswordTests(unittest.TestCase):
    def test_a_password_in_a_web_address_is_reported(self):
        line = "index-url = https://bob:" + "Xk9mQ2zpL4" + "@pypi.internal/simple"
        self.assertEqual(rules("pip.conf", line), ["url-password"])

    def test_placeholders_ports_and_local_addresses_are_not(self):
        for line in ("https://user:password@example.com", "https://x:${TOKEN_2}@github.com/a/b",
                     "https://example.com:8080/@scope/pkg1", "http://admin:" + "admin12345" + "@localhost:3000",
                     "https://user:<password1>@host"):
            self.assertEqual(rules("notes.md", line), [], line)


if __name__ == "__main__":
    unittest.main()
