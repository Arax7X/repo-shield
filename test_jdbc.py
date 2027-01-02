import time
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

    def test_many_addresses_on_one_line_are_checked_quickly(self):
        started = time.time()
        self.assertNotIn("jdbc-password", found("jdbc:a:" * 30000))
        self.assertLess(time.time() - started, 5)
        self.assertIn("jdbc-password", found("jdbc:p6spy:" + SAMPLE))


if __name__ == "__main__":
    unittest.main()
