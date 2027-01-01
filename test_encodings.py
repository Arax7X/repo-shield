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

SECRET = "token=ghp_" + "a1B2" * 9


class EncodingTests(unittest.TestCase):
    def test_utf_16_files_are_read(self):
        for encoding in ("utf-16", "utf-16-be"):
            data = ("\ufeff" + SECRET).encode(encoding if encoding.endswith("be") else encoding + "-le")
            self.assertEqual(len(findings("out.txt", data)), 1, encoding)

    def test_a_byte_order_mark_does_not_hide_install_scripts(self):
        data = b'\xef\xbb\xbf{"scripts": {"postinstall": "node x.js"}}'
        self.assertEqual([f["category"] for f in findings("package.json", data)], ["supply-chain"])


if __name__ == "__main__":
    unittest.main()
