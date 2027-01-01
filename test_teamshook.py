import unittest

import repo_shield

# Built from parts so that this file holds no real-looking secret.
SAMPLE = "https://acme.webhook" + ".office.com/webhookb2/" + "a1b2" * 9 + "@" + "c3d4" * 9 + "/IncomingWebhook/" + "e5f6" * 8
FINE = "https://acme.webhook.office.com/webhookb2/"


def found(value):
    text = "x = '" + value + "'"
    return [r for r, p in repo_shield.SECRET_RULES if p.search(text)]


class TeamshookTest(unittest.TestCase):
    def test_the_real_shape_is_found_and_a_placeholder_is_not(self):
        self.assertIn("teams-webhook", found(SAMPLE))
        self.assertNotIn("teams-webhook", found(FINE))


if __name__ == "__main__":
    unittest.main()
