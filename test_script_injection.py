import tempfile
import unittest
from pathlib import Path

import repo_shield


def pasted(steps):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, ".github", "workflows", "a.yml")
        path.parent.mkdir(parents=True)
        path.write_text("on: issues\njobs:\n  a:\n    steps:\n" + steps, encoding="utf-8")
        found = repo_shield.scan(Path(folder))["findings"]
    return [f["evidence"] for f in found if "pasted into a script" in f["evidence"]]


class ScriptInjectionTest(unittest.TestCase):
    def test_run_and_script_blocks(self):
        self.assertEqual(pasted('      - run: echo "${{ github.event.issue.title }}"\n'),
                         ["Text from outside is pasted into a script: github.event.issue.title"])
        self.assertEqual(len(pasted("      - run: |\n          git checkout ${{ github.head_ref }}\n")), 1)
        self.assertEqual(len(pasted("      - uses: actions/github-script@v7\n        with:\n"
                                    "          script: |\n            log(`${{ github.event.comment.body }}`)\n")), 1)

    def test_safe_uses(self):
        self.assertEqual(pasted('      - env:\n          TITLE: ${{ github.event.issue.title }}\n'
                                '        run: echo "$TITLE"\n'), [])
        self.assertEqual(pasted("      - run: |\n          make\n        env:\n          B: ${{ github.head_ref }}\n"), [])
        self.assertEqual(pasted("      - run: echo ${{ contains(github.event.comment.body, '/go') }}\n"), [])
        self.assertEqual(pasted("      - run: echo ${{ github.event.issue.number }}\n"), [])


if __name__ == "__main__":
    unittest.main()
