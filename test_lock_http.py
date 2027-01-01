import unittest

from test_continued import findings


def evidence(name, text):
    return [f["evidence"] for f in findings(name, text.encode()) if f["category"] == "supply-chain"]


class LockHttpTest(unittest.TestCase):
    def test_plain_http(self):
        self.assertEqual(len(evidence("package-lock.json", '{"resolved": "http://r.test/a.tgz"}')), 1)
        self.assertEqual(len(evidence("yarn.lock", '  resolved "http://r.test/a.tgz"\\n')), 1)

    def test_https(self):
        self.assertEqual(evidence("package-lock.json", '{"resolved": "https://r.test/a.tgz"}'), [])

if __name__ == "__main__":
    unittest.main()
