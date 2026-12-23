import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)", re.MULTILINE)


class WorkflowFileTests(unittest.TestCase):
    def test_oci_scan_only_can_skip_candidate_upload(self):
        workflow = (ROOT / ".github/workflows/build-scan-oci.yml").read_text()
        self.assertRegex(
            workflow,
            r"(?m)^      upload_candidate:\n        description: .*\n"
            r"        required: false\n        default: true\n        type: boolean$",
        )
        self.assertIn(
            "id: upload\n        if: ${{ inputs.upload_candidate && success() && "
            "steps.record.outcome == 'success' }}",
            workflow,
        )

    def test_oci_layout_scan_keeps_archive_evidence(self):
        workflow = (ROOT / ".github/workflows/build-scan-oci.yml").read_text()
        scan = (ROOT / "actions/scan-image/action.yml").read_text()
        self.assertRegex(
            workflow,
            r"(?m)^      scan_oci_layout:\n        description: .*\n"
            r"        required: false\n        default: false\n        type: boolean$",
        )
        self.assertIn("format('type=oci,tar=false,dest={0}/layout'", workflow)
        self.assertIn("inputs.scan_oci_layout && 'oci-dir' || 'oci-archive'", workflow)
        self.assertIn('source_ref="oci-dir:$LAYOUT"', scan)
        self.assertIn("--fail-on high", scan)
        self.assertLess(
            workflow.index('tar -C "$LAYOUT"'),
            workflow.index("- name: Record evidence after the platform scans pass"),
        )

    def test_grype_report_budget_keeps_the_severity_gate(self):
        action = (ROOT / "actions/scan-image/action.yml").read_text()
        script = textwrap.dedent(action.split("      run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scanner = root / "grype"
            scanner.write_text(textwrap.dedent("""\
                #!/usr/bin/env python3
                import json
                import os
                import sys
                from pathlib import Path

                assert sys.argv[sys.argv.index('--fail-on') + 1] == 'high'
                severity = os.environ['SCANNER_SEVERITY']
                report = {'matches': [{'vulnerability': {'severity': severity}}], 'detail': 'a' * (5 * 1024 * 1024)}
                Path(sys.argv[sys.argv.index('--file') + 1]).write_text(json.dumps(report))
                sys.exit(2 if severity == 'High' else 0)
                """))
            scanner.chmod(0o755)
            archive = root / "candidate.tar"
            archive.touch()
            for platforms, severity, expected_status in (
                ("linux/amd64", "Medium", 0),
                ("linux/amd64", "High", 1),
                (",".join(f"linux/arch{i}" for i in range(8)), "Medium", 1),
            ):
                with self.subTest(platforms=platforms, severity=severity):
                    result = subprocess.run(["bash", "-c", script], text=True, capture_output=True, env={
                        **os.environ, "GRYPE_BIN": str(scanner), "REPORT_DIRECTORY": str(root),
                        "ARCHIVE": str(archive), "TRANSPORT": "oci-archive", "PLATFORMS": platforms,
                        "SCANNER_SEVERITY": severity, "GITHUB_OUTPUT": str(root / "output"),
                    })
                    self.assertEqual(result.returncode, expected_status, result.stderr)
                    report = json.loads((root / "grype.json").read_text())["reports"]
                    if platforms == "linux/amd64":
                        self.assertEqual(report[platforms]["matches"][0]["vulnerability"]["severity"], severity)
                    else:
                        self.assertTrue(all(platform_report is None for platform_report in report.values()))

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

    def test_composite_timeouts_are_owned_by_calling_jobs(self):
        for path in (ROOT / "actions").glob("*/action.yml"):
            with self.subTest(action=path.parent.name):
                self.assertNotRegex(path.read_text(), r"(?m)^\s+timeout-minutes:")

    def test_shared_build_exposes_upstream_identities_without_default_push(self):
        build = (ROOT / "actions" / "build-image" / "action.yml").read_text()
        self.assertRegex(build, r"(?m)^  push:\n    description: .*\n    required: false\n    default: 'false'$")
        for output in ("imageid", "digest", "metadata"):
            with self.subTest(output=output):
                self.assertIn(f"value: ${{{{ steps.build.outputs.{output} }}}}", build)
        for workflow in ("build-scan-oci.yml", "build-scan-registry.yml"):
            content = (ROOT / ".github" / "workflows" / workflow).read_text()
            self.assertIn("uses: ./commons/actions/build-image", content)

    def test_remote_buildkit_uses_the_private_runner_tls_mount(self):
        action = (ROOT / "actions" / "setup-private-buildkit" / "action.yml").read_text()
        remote = action.split("- name: Connect to the fixed private BuildKit endpoint over TLS", 1)[1]
        remote = remote.split("\n    - name:", 1)[0]
        for setting in (
            "if: ${{ inputs.profile == 'remote-tls' }}",
            "cache-binary: false",
            "driver: remote",
            "endpoint: tcp://buildkit:1234",
            "cacert=/run/buildkit/tls/ca.pem",
            "cert=/run/buildkit/tls/client.pem",
            "key=/run/buildkit/tls/client.key",
        ):
            with self.subTest(setting=setting):
                self.assertIn(setting, remote)

    def test_semgrep_readonly_and_sarif_permissions_are_distinct(self):
        workflows = ROOT / ".github" / "workflows"
        readonly = (workflows / "audit-semgrep.yml").read_text()
        upload = (workflows / "publish-semgrep-sarif.yml").read_text()
        self.assertNotIn("security-events:", readonly)
        self.assertNotIn("upload-sarif@", readonly)
        self.assertIn("fail_on_findings: ${{ inputs.fail_on_findings }}", readonly)
        self.assertIn("security-events: write", upload)
        self.assertIn("github.actor != 'dependabot[bot]'", upload)
        self.assertIn("github.event.pull_request.head.repo.id == github.event.repository.id", upload)
        self.assertIn("sha: ${{ github.sha }}", upload)


if __name__ == "__main__":
    unittest.main()
