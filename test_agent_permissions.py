import json
import unittest

from test_continued import findings


def agent(name, data):
    text = data if isinstance(data, str) else json.dumps(data)
    return [f["evidence"] for f in findings(name, text.encode()) if f["category"] == "ai-agent"]


class AgentPermissionTest(unittest.TestCase):
    def test_wide_open(self):
        data = {"permissions": {"defaultMode": "bypassPermissions", "allow": ["Bash(*)"]}}
        self.assertEqual(len(agent(".claude/settings.json", data)), 2)

    def test_narrow_and_unrelated(self):
        self.assertEqual(agent(".claude/settings.json", {"permissions": {"allow": ["Bash(npm test)"]}}), [])
        self.assertEqual(agent("app/settings.json", {"permissions": {"defaultMode": "bypassPermissions"}}), [])


if __name__ == "__main__":
    unittest.main()
