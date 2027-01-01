import unittest

from test_continued import findings


class AllServersTest(unittest.TestCase):
    def test_auto_approval(self):
        data = b'{"enableAllProjectMcpServers": true}'
        found = findings(".claude/settings.json", data)
        self.assertEqual([f["category"] for f in found], ["ai-agent"])

    def test_off(self):
        self.assertEqual(findings(".claude/settings.json", b'{"enableAllProjectMcpServers": false}'), [])


if __name__ == "__main__":
    unittest.main()
