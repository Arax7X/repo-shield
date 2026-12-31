import unittest

import repo_shield


class CloudKeyTest(unittest.TestCase):
    def test_each_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        samples = [
            "ya" + "29." + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "GO" + "CSPX-" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "da" + "pi" + "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d",
            "pu" + "l-" + "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d",
            "dp" + ".pt." + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B"
        ]
        names = ["google-oauth-token", "google-client-secret", "databricks-token", "pulumi-token", "doppler-token"]
        for sample, name in zip(samples, names):
            with self.subTest(name):
                self.assertIn(name, [r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample)])
                self.assertEqual([r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample[:10])], [])


if __name__ == "__main__":
    unittest.main()
