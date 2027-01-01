import unittest

import repo_shield

# Built from parts so that this file holds no real-looking secret.
SAMPLE = "jdbc:postgresql://db/app?user=a&pass" + "word=hunter2x"
FINE = "jdbc:postgresql://db/app?user=a&password=${DB_PASSWORD}"


def found(value):
    text = "x = '" + value + "'"
    return [r for r, p in repo_shield.SECRET_RULES if p.search(text)]


class JdbcTest(unittest.TestCase):
    def test_the_real_shape_is_found_and_a_placeholder_is_not(self):
        self.assertIn("jdbc-password", found(SAMPLE))
        self.assertNotIn("jdbc-password", found(FINE))


if __name__ == "__main__":
    unittest.main()
