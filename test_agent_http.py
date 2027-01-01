import json
import unittest

from test_continued import findings


def agent(name, data):
    text = data if isinstance(data, str) else json.dumps(data)
    return [f["evidence"] for f in findings(name, text.encode()) if f["category"] == "ai-agent"]


class AgentHttpTest(unittest.TestCase):
    def test_plain_http(self):
        self.assertEqual(len(agent(".mcp.json", {"mcpServers": {"a": {"url": "http://x.test/mcp"}}})), 1)

    def test_local_and_https(self):
        data = {"mcpServers": {"a": {"url": "http://localhost:3000"}, "b": {"url": "https://x.test"}}}
        self.assertEqual(agent(".mcp.json", data), [])


if __name__ == "__main__":
    unittest.main()
