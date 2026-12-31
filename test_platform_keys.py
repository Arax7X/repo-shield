import unittest

import repo_shield


class PlatformKeyTest(unittest.TestCase):
    def test_each_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        samples = [
            "dc" + "kr_pat_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B",
            "ru" + "bygems_" + "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d",
            "gl" + "rt-" + "a1B2a1B2a1B2a1B2a1B2",
            "nf" + "p_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "sb" + "p_" + "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d",
            "ps" + "cale_tkn_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2"
        ]
        names = ["docker-token", "rubygems-key", "gitlab-runner-token", "netlify-token", "supabase-token", "planetscale-token"]
        for sample, name in zip(samples, names):
            with self.subTest(name):
                self.assertIn(name, [r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample)])
                self.assertEqual([r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample[:10])], [])


if __name__ == "__main__":
    unittest.main()
