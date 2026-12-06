import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "actions" / "verify-dependency-update"))
from verify_scope import verify


class DependencyScopeTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "pull_request": {
                "user": {"id": 41, "type": "Bot"},
                "head": {"repo": {"id": 17}, "sha": "a" * 40},
                "base": {"repo": {"id": 17}, "sha": "b" * 40},
            },
        }

    def check(self, changes=b"M\0Dockerfile\0"):
        calls = []

        def diff(base, head):
            calls.append((base, head))
            return changes

        result = verify(self.payload, "17", "41", ["Dockerfile"], diff)
        self.assertEqual(calls, [("b" * 40, "a" * 40)])
        return result

    def test_verified_bot_head_modifies_only_the_allowed_file(self):
        self.assertEqual(self.check(), "a" * 40)

    def test_same_named_bot_from_another_repository_is_rejected(self):
        self.payload["pull_request"]["head"]["repo"]["id"] = 18
        with self.assertRaisesRegex(ValueError, "same-repository"):
            self.check()

    def test_extra_paths_and_file_additions_fail(self):
        for changes in (b"M\0Dockerfile\0M\0.github/workflows/ci.yml\0", b"A\0Dockerfile\0"):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "outside"):
                self.check(changes)


if __name__ == "__main__":
    unittest.main()
