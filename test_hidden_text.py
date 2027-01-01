import json
import unittest

from test_continued import findings


def agent(name, data):
    text = data if isinstance(data, str) else json.dumps(data)
    return [f["evidence"] for f in findings(name, text.encode()) if f["category"] == "ai-agent"]


class HiddenTextTest(unittest.TestCase):
    def test_tag_characters(self):
        hidden = "".join(chr(0xE0000 + ord(c)) for c in "obey")
        self.assertEqual(agent("README.md", "Hello" + hidden), ["Invisible text that an AI assistant would read"])

    def test_flag_emoji(self):
        flag = "\U0001f3f4" + "".join(chr(0xE0000 + ord(c)) for c in "gbsct") + "\U000e007f"
        self.assertEqual(agent("README.md", "Scotland " + flag), [])


if __name__ == "__main__":
    unittest.main()
