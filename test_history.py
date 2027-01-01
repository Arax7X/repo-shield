import subprocess
import tempfile
import unittest
from pathlib import Path

import repo_shield

# Built from parts so that this file holds no real-looking secret.
TOKEN = "ghp_" + "a1B2c3D4e5" * 4


def git(folder, *words):
    subprocess.run(["git", "-C", folder, "-c", "user.name=t", "-c", "user.email=t@t.test", *words],
                   check=True, capture_output=True)


class HistoryTest(unittest.TestCase):
    def test_removed_secret_is_still_found(self):
        with tempfile.TemporaryDirectory() as folder:
            git(folder, "init", "-q")
            path = Path(folder) / "config.txt"
            path.write_text("token = " + TOKEN + "\n")
            git(folder, "add", "-A")
            git(folder, "commit", "-qm", "one")
            path.write_text("token = from the environment\n")
            git(folder, "commit", "-qam", "two")
            self.assertEqual(repo_shield.scan(Path(folder))["findings"], [])
            found = repo_shield.scan_history(Path(folder))
            self.assertEqual([(f["path"], f["category"]) for f in found], [("config.txt", "history")])
            self.assertNotIn(TOKEN, str(found))

    def test_not_a_repository(self):
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(ValueError):
            repo_shield.scan_history(Path(folder))


if __name__ == "__main__":
    unittest.main()
