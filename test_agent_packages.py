import json
import unittest

from test_continued import findings


def agent(name, data):
    text = data if isinstance(data, str) else json.dumps(data)
    return [f["evidence"] for f in findings(name, text.encode()) if f["category"] == "ai-agent"]


class AgentPackageTest(unittest.TestCase):
    def test_unpinned(self):
        data = {"mcpServers": {"a": {"command": "npx", "args": ["-y", "@x/server"]}}}
        self.assertEqual(agent(".mcp.json", data), ["Server a downloads @x/server without a fixed version"])

    def test_pinned(self):
        data = {"mcpServers": {"a": {"command": "npx", "args": ["-y", "@x/server@1.2.0"]},
                               "b": {"command": "uvx", "args": ["tool==2.0"]},
                               "c": {"command": "node", "args": ["server.js"]}}}
        self.assertEqual(agent(".mcp.json", data), [])


if __name__ == "__main__":
    unittest.main()
