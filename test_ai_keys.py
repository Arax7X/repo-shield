import unittest

import repo_shield


class AiKeyTest(unittest.TestCase):
    def test_each_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        samples = [
            "gs" + "k_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "r8" + "_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a"
        ]
        names = ["groq-key", "replicate-token"]
        for sample, name in zip(samples, names):
            with self.subTest(name):
                self.assertIn(name, [r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample)])
                self.assertEqual([r for r, p in repo_shield.SECRET_RULES if p.search("x = " + sample[:10])], [])


if __name__ == "__main__":
    unittest.main()
