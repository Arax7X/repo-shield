import unittest

import repo_shield


class SaasKeyTest(unittest.TestCase):
    def test_each_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        samples = [
            "AT" + "ATT3" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "nt" + "n_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1",
            "fi" + "gd_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "NR" + "AK-" + "A1B2A1B2A1B2A1B2A1B2A1B2A1B",
            "sq" + "0atp-" + "a1B2a1B2a1B2a1B2a1B2a1"
        ]
        names = ["atlassian-token", "notion-token", "figma-token", "newrelic-key", "square-token"]
        for sample, name in zip(samples, names):
            with self.subTest(name):
                self.assertIn(name, [r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample)])
                self.assertEqual([r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample[:10])], [])


if __name__ == "__main__":
    unittest.main()
