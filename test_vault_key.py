import unittest

import repo_shield


class VendorKeyTest(unittest.TestCase):
    def test_it_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        sample = "hvs." + "CAESa1B2" * 4
        found = [r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample)]
        self.assertIn("vault-token", found)
        self.assertEqual([r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample[:12])], [])


if __name__ == "__main__":
    unittest.main()
