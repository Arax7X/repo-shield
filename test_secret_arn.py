import unittest

import repo_shield


def rules(text):
    return [rule for _, rule in repo_shield.secret_matches(text, ".json", set())]


class SecretArnTest(unittest.TestCase):
    def test_the_address_of_a_secret_is_not_a_secret(self):
        for region in ("us-east-1:123456789012", "${AWS::Region}:${AWS::AccountId}"):
            arn = '{"valueFrom": "arn:aws:secretsmanager:%s:secret:prod/db-AbCdEf"}' % region
            self.assertEqual(rules(arn), [], arn)

    def test_a_value_set_beside_it_is_still_found(self):
        self.assertEqual(rules("secret:" + "Abcd1234efgh5678"), ["generic-secret"])


if __name__ == "__main__":
    unittest.main()
