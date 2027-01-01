import unittest

import repo_shield

# Built from parts so that this file holds no real-looking secret.
SAMPLE = "whsec" + "_" + "a1B2" * 8
FINE = "whsec_test"


def found(value):
    text = "x = '" + value + "'"
    return [r for r, p in repo_shield.SECRET_RULES if p.search(text)]


class WhsecTest(unittest.TestCase):
    def test_the_real_shape_is_found_and_a_placeholder_is_not(self):
        self.assertIn("stripe-webhook-secret", found(SAMPLE))
        self.assertNotIn("stripe-webhook-secret", found(FINE))


if __name__ == "__main__":
    unittest.main()
