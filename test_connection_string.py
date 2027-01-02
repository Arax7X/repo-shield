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


class ConnectionStringTests(unittest.TestCase):
    def test_a_password_in_a_connection_string_is_reported(self):
        line = '{"db": "Server=db1;Uid=sa;Pwd=' + "Xk9#mQ2z" + ';"}'
        self.assertEqual(rules("appsettings.json", line), ["connection-string-password"])

    def test_a_variable_is_not(self):
        self.assertEqual(rules("appsettings.json", '"Server=db1;Uid=sa;Pwd=${DB_PASSWORD_1};"'), [])


if __name__ == "__main__":
    unittest.main()
