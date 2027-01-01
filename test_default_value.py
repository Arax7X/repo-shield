import tempfile
import unittest
from pathlib import Path

import repo_shield

# Built from parts so that this file holds no real-looking secret.
def findings(name, data):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return repo_shield.scan(Path(folder))["findings"]


class DefaultValueTests(unittest.TestCase):
    def test_a_placeholder_default_is_not_a_secret(self):
        line = b"POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-changeme123456}\n"
        self.assertEqual(findings("compose.yml", line), [])

    def test_a_real_default_still_is(self):
        line = "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-" + "q7" * 8 + "}\n"
        self.assertEqual(len(findings("compose.yml", line.encode())), 1)


if __name__ == "__main__":
    unittest.main()
