import tempfile
import unittest
from pathlib import Path

import repo_shield

# Built from parts so that this file holds no real-looking secret.
def findings(name, data):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return repo_shield.scan(Path(folder))["findings"]


class TypedAssignTests(unittest.TestCase):
    def test_a_value_with_a_type_written_before_it_is_reported(self):
        value = "k9" * 10
        for name, line in (("a.py", 'api_key: str = "{}"'), ("a.ts", 'const apiKey: string = "{}";'),
                           ("a.go", 'const apiKey string = "{}"')):
            self.assertEqual(len(findings(name, line.format(value).encode())), 1, line)
        line = 'password: str = "' + "Tr0ub4dor" + '&3horse!"'
        self.assertEqual(len(findings("a.py", line.encode())), 1)

    def test_a_type_with_no_value_or_a_computed_one_is_not(self):
        for line in (b"password: string;", b"const password: string = props.password;",
                     b"def f(token: str = default_token):"):
            self.assertEqual(findings("a.ts", line), [], line)


if __name__ == "__main__":
    unittest.main()
