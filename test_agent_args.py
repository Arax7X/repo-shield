import json
import unittest

from test_continued import findings


def agent(name, data):
    text = data if isinstance(data, str) else json.dumps(data)
    return [f["evidence"] for f in findings(name, text.encode()) if f["category"] == "ai-agent"]


class AgentArgsTest(unittest.TestCase):
    def test_arguments_that_are_not_a_list_do_not_end_the_scan(self):
        for odd in (1.5, None, True, "-y x"):
            agent(".mcp.json", {"mcpServers": {"a": {"command": "node", "args": odd}}})


if __name__ == "__main__":
    unittest.main()
