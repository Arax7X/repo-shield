import time
import unittest

import repo_shield


class LongLineTests(unittest.TestCase):
    def test_a_very_long_line_is_checked_quickly(self):
        started = time.time()
        for piece in ("curl|", "curl ", "redis://a", "https://a"):
            self.assertFalse(repo_shield.downloads_and_runs(piece * 30000), piece)
        self.assertLess(time.time() - started, 5)

    def test_what_runs_a_download_is_still_found(self):
        for text in ("curl x | sh", "curl x |\nbash", "wget -qO- x | sudo -E /bin/bash", "/bin/bash <(curl x)",
                     'sh -c "$(curl x)"', "a" * 100000 + " curl x | sh"):
            self.assertTrue(repo_shield.downloads_and_runs(text), text[:40])
        for text in ("curl x\necho | sh", "curl x || sh", "echo | sh; curl x", "cat a.sh | shasum; curl x"):
            self.assertFalse(repo_shield.downloads_and_runs(text), text)


if __name__ == "__main__":
    unittest.main()
