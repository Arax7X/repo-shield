import unittest

import repo_shield


class VendorKeyTest(unittest.TestCase):
    def test_it_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        sample = "glsa_" + "a1B2" * 8 + "_" + "0a1b2c3d"
        found = [r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample)]
        self.assertIn("grafana-token", found)
        self.assertEqual([r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample[:12])], [])


if __name__ == "__main__":
    unittest.main()
