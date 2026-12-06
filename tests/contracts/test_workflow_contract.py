import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)", re.MULTILINE)


class WorkflowFileTests(unittest.TestCase):
    def test_external_action_dependencies_are_immutable(self):
        files = list((ROOT / ".github" / "workflows").glob("*.yml"))
        files.extend((ROOT / "actions").glob("*/action.yml"))
        self.assertTrue(files)
        for path in files:
            for reference in USES.findall(path.read_text()):
                if reference.startswith("./"):
                    continue
                with self.subTest(path=path.relative_to(ROOT), reference=reference):
                    self.assertRegex(reference, r"^[^@\s]+@[0-9a-f]{40}$")

    def test_workflow_runner_selection_is_explicit(self):
        files = list((ROOT / ".github" / "workflows").glob("*.yml"))
        for path in files:
            text = path.read_text()
            with self.subTest(workflow=path.name):
                for value in re.findall(r"^\s*runs-on:\s*(.*?)\s*$", text, re.MULTILINE):
                    self.assertIn(value, {
                        "${{ inputs.runner_label }}",
                        "${{ vars.COMMONS_RUNNER_LABEL }}",
                        "${{ vars.COMMONS_IMAGE_RUNNER_LABEL }}",
                    })
                if re.search(r"^  workflow_call:", text, re.MULTILINE):
                    label = re.search(r"^      runner_label:\n((?:^        .*\n)*)", text, re.MULTILINE)
                    self.assertIsNotNone(label, "Reusable workflow must take a caller runner label")
                    self.assertIn("required: true", label.group(1))
                    self.assertNotIn("default:", label.group(1))


if __name__ == "__main__":
    unittest.main()
