import json
import tempfile
import unittest
from pathlib import Path

import repo_shield


def found(scripts):
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "package.json").write_text(json.dumps({"scripts": scripts}), encoding="utf-8")
        return [item["evidence"] for item in repo_shield.scan(Path(folder))["findings"]]


class HuskyTest(unittest.TestCase):
    def test_setting_up_husky_is_not_reported(self):
        for command in ("husky", "husky install"):
            self.assertEqual(found({"prepare": command}), [], command)

    def test_anything_added_to_it_is_still_reported(self):
        self.assertEqual(len(found({"prepare": "husky && node fetch.js"})), 1)
        self.assertEqual(len(found({"postinstall": "husky install"})), 1)


if __name__ == "__main__":
    unittest.main()
