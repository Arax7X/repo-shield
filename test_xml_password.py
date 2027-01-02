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


class XmlPasswordTests(unittest.TestCase):
    def test_a_password_element_is_reported(self):
        line = "<password>" + "Xk9mQ2zpL4" + "</password>"
        self.assertEqual(rules("settings.xml", line), ["xml-password"])

    def test_variables_and_encrypted_values_are_not(self):
        for value in ("${env.PASSWORD_1}", "{COQLCE6DU6GtcS5P=}", "secret"):
            self.assertEqual(rules("settings.xml", "<password>%s</password>" % value), [], value)


if __name__ == "__main__":
    unittest.main()
