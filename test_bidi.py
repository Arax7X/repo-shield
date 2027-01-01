import unittest

from test_continued import findings


class BidiTest(unittest.TestCase):
    def test_in_code(self):
        found = findings("a.py", "x = 1  # \u202e end".encode())
        self.assertEqual([f["category"] for f in found], ["supply-chain"])

    def test_in_prose(self):
        self.assertEqual(findings("a.md", "text \u202b".encode()), [])


if __name__ == "__main__":
    unittest.main()
