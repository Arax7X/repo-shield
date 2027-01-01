import unittest

import repo_shield

# Built from parts so that this file holds no real-looking secret.
SAMPLE = "0a1b2c3d" * 4 + "-us12"
FINE = "build-us12"


def found(value):
    text = "x = '" + value + "'"
    return [r for r, p in repo_shield.SECRET_RULES if p.search(text)]


class MailchimpTest(unittest.TestCase):
    def test_the_real_shape_is_found_and_a_placeholder_is_not(self):
        self.assertIn("mailchimp-key", found(SAMPLE))
        self.assertNotIn("mailchimp-key", found(FINE))


if __name__ == "__main__":
    unittest.main()
