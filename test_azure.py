import unittest

import repo_shield

# Built from parts so that this file holds no real-looking secret.
SAMPLE = "AccountKey" + "=" + "a1B2" * 21 + "=="
FINE = "AccountKey=$KEY"


def found(value):
    text = "x = '" + value + "'"
    return [r for r, p in repo_shield.SECRET_RULES if p.search(text)]


class AzureTest(unittest.TestCase):
    def test_the_real_shape_is_found_and_a_placeholder_is_not(self):
        self.assertIn("azure-storage-key", found(SAMPLE))
        self.assertNotIn("azure-storage-key", found(FINE))


if __name__ == "__main__":
    unittest.main()
