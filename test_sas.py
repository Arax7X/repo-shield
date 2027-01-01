import unittest

import repo_shield

# Built from parts so that this file holds no real-looking secret.
SAMPLE = "https://x.blob.core.windows.net/c?sv=2026-01-01&sig" + "=" + "a1B2" * 11
FINE = "https://x.blob.core.windows.net/c?sv=2026-01-01"


def found(value):
    text = "x = '" + value + "'"
    return [r for r, p in repo_shield.SECRET_RULES if p.search(text)]


class SasTest(unittest.TestCase):
    def test_the_real_shape_is_found_and_a_placeholder_is_not(self):
        self.assertIn("azure-sas-signature", found(SAMPLE))
        self.assertNotIn("azure-sas-signature", found(FINE))


if __name__ == "__main__":
    unittest.main()
