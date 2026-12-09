import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ACTION = Path(__file__).resolve().parents[2] / "actions" / "container-security"
PARTIAL_PROFILES = (
    "anchore-syft-0.24.3-grype-7.4.2-upload-7.0.1-partial-minimized",
    "anchore-syft-0.24.4-grype-7.4.2-upload-7.0.2-partial-minimized",
    "anchore-syft-0.24.4-grype-7.4.3-upload-7.0.2-partial-minimized",
)

QUALIFICATION_PROFILES = (
    "anchore-syft-0.24.4-grype-7.4.2-upload-7.0.2-qualification",
    "anchore-syft-0.24.4-grype-7.4.3-upload-7.0.2-qualification",
)


class ContainerScanProfiles(unittest.TestCase):
    def test_version_named_profiles_keep_their_action_pins(self):
        content = (ACTION / "action.yml").read_text(encoding="utf-8")
        steps = content.split("\n    - name: ")
        for condition, pin in (
            (
                "&& startsWith(inputs.profile, 'anchore-syft-0.24.3-')",
                "anchore/sbom-action/download-syft@66cbf4bc1f1c0d2edc94016e65bc221b6bb0ad6c # v0.24.3",
            ),
            (
                "&& !startsWith(inputs.profile, 'anchore-syft-0.24.3-')",
                "anchore/sbom-action/download-syft@dfcb83b97731532d72be422cbc51ee64adb6fd56 # v0.24.4",
            ),
            (
                "&& !startsWith(inputs.profile, 'anchore-syft-0.24.4-grype-7.4.3-')",
                "anchore/scan-action/download-grype@27805bf3b4e84b4a5c980df22ed233c00390a439 # v7.4.2",
            ),
            (
                "&& startsWith(inputs.profile, 'anchore-syft-0.24.4-grype-7.4.3-')",
                "anchore/scan-action/download-grype@11983a512817154c80a9db660c1a184be7513ed6 # v7.4.3",
            ),
            (
                "inputs.profile == 'anchore-syft-0.24.3-grype-7.4.2-upload-7.0.1'",
                "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1",
            ),
            (
                "&& !startsWith(inputs.profile, 'anchore-syft-0.24.3-')",
                "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
            ),
        ):
            with self.subTest(pin=pin):
                matches = [
                    step
                    for step in steps
                    if condition in step and f"\n      uses: {pin}\n" in step
                ]
                self.assertEqual(len(matches), 1)

    def run_profile(self, workspace, profile, operation, phase="scan", **extra_environment):
        environment = {
            **os.environ,
            "GITHUB_REPOSITORY": "owner/repo",
            "RUNNER_TEMP": str(workspace / "temp"),
            "SECURITY_ACTION_PATH": str(ACTION),
            "SECURITY_ARTIFACT_NAME": "release-archive",
            "SECURITY_PLATFORMS": "linux/amd64,linux/arm64",
            "SECURITY_PROFILE": profile,
            "SECURITY_PHASE": phase,
            "SECURITY_IMAGE": "oci-dir:/tmp/candidate",
            "SECURITY_PUBLISH": "false",
            "SECURITY_REPORT_DIRECTORY": str(workspace / "reports"),
            "SECURITY_REPORT_REVISION": "a" * 40,
            **extra_environment,
        }
        return subprocess.run(
            ["bash", str(ACTION / "container-security.sh"), operation],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_partial_profiles_validate_for_prepare_and_scan(self):
        for profile in PARTIAL_PROFILES:
            for phase in ("prepare", "scan"):
                with self.subTest(profile=profile, phase=phase):
                    result = self.run_profile(
                        Path("/tmp"), profile, "validate", phase
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_retains_the_available_platform_under_the_purpose_name(self):
        for profile in PARTIAL_PROFILES:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                workspace = Path(directory)
                reports = workspace / "reports"
                reports.mkdir()
                (reports / "linux-amd64.grype.json").write_text('{"matches": []}')
                result = self.run_profile(workspace, profile, "minimize")
                self.assertEqual(result.returncode, 0, result.stderr)
                minimized = workspace / "temp" / "security-high-critical-release-archive.min.json"
                self.assertEqual(len(json.loads(minimized.read_text())["reports"]), 1)

    def test_does_not_emit_an_artifact_when_all_reports_are_missing(self):
        for profile in PARTIAL_PROFILES:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                workspace = Path(directory)
                result = self.run_profile(workspace, profile, "minimize")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("No Grype JSON report", result.stderr)
                self.assertEqual(list((workspace / "temp").glob("*.json")), [])

    def test_qualification_profiles_record_the_gate_and_retain_available_findings(self):
        for profile in QUALIFICATION_PROFILES:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                workspace = Path(directory)
                reports = workspace / "reports"
                reports.mkdir()
                (reports / "gate.txt").write_text("linux/amd64 PASS\n")
                (reports / "linux-amd64.grype.json").write_text('{"matches": []}')
                log = workspace / "qualification.log"

                validated = self.run_profile(workspace, profile, "validate")
                self.assertEqual(validated.returncode, 0, validated.stderr)
                result = self.run_profile(
                    workspace, profile, "minimize",
                    QUAL_LOG_PATH=str(log),
                    QUAL_PHASE="cold",
                    GITHUB_RUN_ID="123",
                    QUAL_TRIAL_ID="test-trial",
                    QUAL_SLOT="one",
                )

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(
                    "QUAL_SECURITY_GATE_PASS phase=cold run=123 trial=test-trial slot=one",
                    log.read_text(),
                )
                minimized = workspace / "temp" / "security-high-critical-release-archive.min.json"
                self.assertEqual(len(json.loads(minimized.read_text())["reports"]), 1)
