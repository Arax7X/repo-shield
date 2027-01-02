import unittest

import repo_shield


def rules(text, suffix=""):
    return [rule for _, rule in repo_shield.secret_matches(text, suffix, set())]


class EnvPasswordTest(unittest.TestCase):
    def test_punctuated_value(self):
        self.assertEqual(rules("MYSQL_PWD=Xk9#mQ2vLp8\n"), ["env-password"])
        self.assertEqual(rules("export DB_PASSWORD=a1!b2@c3#d4\n"), ["env-password"])

    def test_not_a_password(self):
        for line in ["DB_PASSWORD=${DB_PASSWORD}", "OLDPWD=/home/a1!/src", "DB_PASSWORD=<your-p4ss!>",
                     "SECRET=word-1!", "AUTH_TOKEN=https://a.example/v1?x=2"]:
            self.assertEqual(rules(line + "\n"), [], line)
        self.assertEqual(rules("DB_PASSWORD=a1!b2@c3#d4\n", ".md"), [])


if __name__ == "__main__":
    unittest.main()
