import unittest

import repo_shield

# Built from parts so that this file holds no real-looking secret.
SAMPLE = "xapp" + "-1-A0B1C2D3E4-1234567890123-" + "a1b2" * 16
FINE = "xapp-1-example"


def found(value):
    text = "x = '" + value + "'"
    return [r for r, p in repo_shield.SECRET_RULES if p.search(text)]


class SlackappTest(unittest.TestCase):
    def test_the_real_shape_is_found_and_a_placeholder_is_not(self):
        self.assertIn("slack-app-token", found(SAMPLE))
        self.assertNotIn("slack-app-token", found(FINE))


if __name__ == "__main__":
    unittest.main()
