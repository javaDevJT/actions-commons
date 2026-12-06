import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ACTION = Path(__file__).resolve().parents[2] / "actions" / "container-security"
PROFILE = "anchore-syft-0.24.3-grype-7.4.2-upload-7.0.1-partial-minimized"


class ContainerScanProfiles(unittest.TestCase):
    def minimize(self, workspace):
        environment = {
            **os.environ,
            "GITHUB_REPOSITORY": "owner/repo",
            "RUNNER_TEMP": str(workspace / "temp"),
            "SECURITY_ACTION_PATH": str(ACTION),
            "SECURITY_ARTIFACT_NAME": "release-archive",
            "SECURITY_PLATFORMS": "linux/amd64,linux/arm64",
            "SECURITY_PROFILE": PROFILE,
            "SECURITY_REPORT_DIRECTORY": str(workspace / "reports"),
            "SECURITY_REPORT_REVISION": "a" * 40,
        }
        return subprocess.run(
            ["bash", str(ACTION / "container-security.sh"), "minimize"],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_retains_the_available_platform_under_the_purpose_name(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            reports = workspace / "reports"
            reports.mkdir()
            (reports / "linux-amd64.grype.json").write_text('{"matches": []}')
            result = self.minimize(workspace)
            self.assertEqual(result.returncode, 0, result.stderr)
            minimized = workspace / "temp" / "security-high-critical-release-archive.min.json"
            self.assertEqual(len(json.loads(minimized.read_text())["reports"]), 1)

    def test_does_not_emit_an_artifact_when_all_reports_are_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            result = self.minimize(workspace)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("No Grype JSON report", result.stderr)
            self.assertEqual(list((workspace / "temp").glob("*.json")), [])
