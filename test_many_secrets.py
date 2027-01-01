import unittest

import repo_shield

# Built from parts so that this file holds no real-looking secret.
import time

ROWS = 30000


class ManySecretsTests(unittest.TestCase):
    def test_a_large_dump_is_read_quickly_with_the_right_lines(self):
        text = "".join('password="abc{:012d}"\n'.format(i) for i in range(ROWS))
        started = time.time()
        found = repo_shield.secret_matches(text, ".txt", set())
        self.assertLess(time.time() - started, 10)
        self.assertEqual([line for line, _ in found], list(range(1, ROWS + 1)))


if __name__ == "__main__":
    unittest.main()
