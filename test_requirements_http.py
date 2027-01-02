import tempfile
import unittest
from pathlib import Path

import repo_shield


def plain(text, name="requirements.txt"):
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, name).write_text(text, encoding="utf-8")
        found = repo_shield.scan(Path(folder))["findings"]
    return any("without encryption" in f["evidence"] for f in found)


class RequirementsHttpTest(unittest.TestCase):
    def test_plain_addresses(self):
        for text in ["--index-url http://pypi.example.com/simple\n", "-e git+git://github.com/a/b.git#egg=b\n",
                     "pkg @ http://example.com/pkg.tar.gz\n"]:
            self.assertTrue(plain(text, "requirements-dev.txt"), text)

    def test_encrypted_local_and_comments(self):
        self.assertFalse(plain("--index-url https://pypi.org/simple\n# http://docs.example.com\nrequests\n"))
        self.assertFalse(plain("-i http://localhost:8080/simple\n"))


if __name__ == "__main__":
    unittest.main()
