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


class KubeconfigTests(unittest.TestCase):
    def test_the_client_key_is_reported_and_the_certificate_is_not(self):
        pem = b64("-----BEGIN " + "RSA PRIVATE KEY-----\n" + "A1b2" * 30)
        self.assertEqual(rules("kubeconfig", "    client-key-data: " + pem), ["private-key"])
        certificate = b64("-----BEGIN CERTIFICATE-----\n" + "A1b2" * 30)
        self.assertEqual(rules("kubeconfig", "    client-certificate-data: " + certificate), [])


if __name__ == "__main__":
    unittest.main()
