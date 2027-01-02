import tempfile
import unittest
from pathlib import Path

import repo_shield


def every(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, ".github", "workflows", "a.yml")
        path.parent.mkdir(parents=True)
        path.write_text(f"jobs:\n  a:\n    env:\n      {line}\n", encoding="utf-8")
        found = repo_shield.scan(Path(folder))["findings"]
    return any(f["evidence"] == "Workflow hands every secret to one step" for f in found)


class AllSecretsTest(unittest.TestCase):
    def test_every_secret_at_once(self):
        self.assertTrue(every("ALL: ${{ toJSON(secrets) }}"))

    def test_one_secret_is_fine(self):
        self.assertFalse(every("TOKEN: ${{ secrets.TOKEN }}"))
        self.assertFalse(every("# ALL: ${{ toJSON(secrets) }}"))


if __name__ == "__main__":
    unittest.main()
