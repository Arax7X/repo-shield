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


class GoAssignTests(unittest.TestCase):
    def test_a_value_set_with_colon_equals_is_reported(self):
        line = 'apiKey := "' + "k9" * 10 + '"\n'
        self.assertEqual(len(findings("main.go", line.encode())), 1)

    def test_reading_a_value_is_not(self):
        self.assertEqual(findings("main.go", b'token := r.Header.Get("Authorization")\n'), [])


if __name__ == "__main__":
    unittest.main()
