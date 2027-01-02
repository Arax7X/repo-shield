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


class DockerLoginTests(unittest.TestCase):
    def test_a_saved_registry_login_is_reported(self):
        auth = b64("bob:" + "made-up-pass1")
        self.assertEqual(rules("config.json", '{"auths": {"r.example": {"auth": "%s"}}}' % auth), ["docker-login"])

    def test_other_auth_fields_are_not(self):
        self.assertEqual(rules("config.json", '{"auth": "' + "oauthbearertoken" + '"}'), [])


if __name__ == "__main__":
    unittest.main()
