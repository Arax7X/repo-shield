import unittest

from test_continued import findings


def evidence(name, text):
    return [f["evidence"] for f in findings(name, text.encode()) if f["category"] == "supply-chain"]


class RemoteDepsTest(unittest.TestCase):
    def test_git_and_url(self):
        text = '{"dependencies": {"a": "git+https://x.test/a.git", "b": "someone/b#main"}}'
        self.assertEqual(len(evidence("package.json", text)), 2)

    def test_registry_local_and_pinned(self):
        text = '{"dependencies": {"a": "^1.2.0", "b": "file:../b", "c": "npm:d@1", "e": "o/e#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}'
        self.assertEqual(evidence("package.json", text), [])

if __name__ == "__main__":
    unittest.main()
