import tempfile
import unittest
from pathlib import Path

import repo_shield

# Built from parts so that this file holds no real-looking secret.
NAME = "PasswordInput" + "2"


def count(name, line):
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / name).write_text(line + "\n")
        return len(repo_shield.scan(Path(folder))["findings"])


class TypeNameTests(unittest.TestCase):
    def test_a_type_annotation_is_not_a_secret(self):
        for line in ("interface A { password: %s }", "type A = { token: %s;", "  password: %s",
                     "function f(password: %s, other: string) {}"):
            self.assertEqual(count("a.ts", line % NAME), 0, line)

    def test_values_are_still_reported(self):
        year = "Summertime" + "2024"
        self.assertEqual(count("a.ts", "// password: " + NAME), 1)
        self.assertEqual(count("a.ts", "password: " + year), 1)
        self.assertEqual(count("a.yml", "password: " + NAME), 1)
        self.assertEqual(count("a.ts", 'const u = "password: %s"' % NAME), 1)


if __name__ == "__main__":
    unittest.main()
