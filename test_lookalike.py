import unittest

import repo_shield


class LookalikeTest(unittest.TestCase):
    def test_typos(self):
        for name, real in (("expres", "express"), ("lodahs", "lodash"), ("axois", "axios"), ("reactt", "react")):
            self.assertEqual(repo_shield.lookalike(name), real, name)

    def test_real_names(self):
        for name in ("react", "preact", "redux", "vue", "express", "tslint", "jslint", "left-pad"):
            self.assertIsNone(repo_shield.lookalike(name), name)


if __name__ == "__main__":
    unittest.main()
