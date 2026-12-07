import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
ACTION = ROOT / "actions" / "scan-runner-image" / "action.yml"


def action_script():
    lines = ACTION.read_text(encoding="utf-8").splitlines()
    marker = lines.index("      run: |", lines.index("    - name: Generate SBOM and scan for vulnerabilities"))
    body = []
    for line in lines[marker + 1 :]:
        if line and not line.startswith("        "):
            break
        body.append(line[8:] if line.startswith("        ") else "")
    return "\n".join(body) + "\n"


class RunnerImageScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.script = action_script()
        self.syft = self.root / "fake-syft"
        self.syft.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "path = next(arg.split('=', 1)[1] for arg in args if arg.startswith('syft-json='))\n"
            "pathlib.Path(path).write_text('{\\\"artifacts\\\":[]}\\n')\n"
            "pathlib.Path(os.environ['SYFT_CAPTURE']).write_text(json.dumps(args))\n"
            "sys.exit(int(os.environ.get('SYFT_STATUS', '0')))\n"
        )
        self.syft.chmod(0o700)
        self.grype = self.root / "fake-grype"
        self.grype.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "path = args[args.index('--file') + 1]\n"
            "pathlib.Path(path).write_text('{\\\"matches\\\":[]}\\n')\n"
            "pathlib.Path(os.environ['GRYPE_CAPTURE']).write_text(json.dumps(args))\n"
            "sys.exit(int(os.environ.get('GRYPE_STATUS', '0')))\n"
        )
        self.grype.chmod(0o700)
        self.archive = self.root / "runner image.tar"
        self.archive.write_bytes(b"docker archive fixture")

    def tearDown(self):
        self.temp.cleanup()

    def run_scan(
        self,
        *,
        report_findings="false",
        repository="javaDevJT/truenas-docker-actions-runner",
        event="push",
        dispatch_input="false",
        syft_status="0",
        grype_status="0",
    ):
        run_root = Path(tempfile.mkdtemp(dir=self.root))
        summary = run_root / "step-summary.md"
        environment = os.environ.copy()
        environment.update(
            {
                "SYFT": str(self.syft),
                "GRYPE": str(self.grype),
                "IMAGE_ARCHIVE": str(self.archive),
                "BYPASS_IMAGE_SCAN_FAILURES": report_findings,
                "CALLER_REPOSITORY": repository,
                "CALLER_EVENT_NAME": event,
                "CALLER_DISPATCH_INPUT": dispatch_input,
                "GITHUB_STEP_SUMMARY": str(summary),
                "SYFT_CAPTURE": str(run_root / "syft-args.json"),
                "GRYPE_CAPTURE": str(run_root / "grype-args.json"),
                "SYFT_STATUS": syft_status,
                "GRYPE_STATUS": grype_status,
            }
        )
        result = subprocess.run(
            ["bash", "-c", self.script],
            cwd=run_root,
            env=environment,
            text=True,
            capture_output=True,
        )
        return run_root, summary, result

    def test_action_keeps_the_runner_tool_pins_and_report_contract(self):
        action = ACTION.read_text(encoding="utf-8")
        for pattern in (
            r"uses: anchore/sbom-action/download-syft@[a-f0-9]{40} # v\d+\.\d+\.\d+",
            r"uses: anchore/scan-action/download-grype@[a-f0-9]{40} # v\d+\.\d+\.\d+",
            r"depName=anchore/syft\n\s+syft-version: v\d+\.\d+\.\d+",
            r"depName=anchore/grype\n\s+grype-version: v\d+\.\d+\.\d+",
        ):
            with self.subTest(pattern=pattern):
                self.assertRegex(action, pattern)
        for value in (
            "cache-db: false",
            "SYFT_GOLANG_CAPTURE_SYMBOLS: all",
            '"docker-archive:$IMAGE_ARCHIVE" -o syft-json=security/sbom.json',
            '"$GRYPE" sbom:security/sbom.json "${severity_gate[@]}" -o json --file security/grype.json',
        ):
            with self.subTest(value=value):
                self.assertIn(value, action)

    def test_strict_scan_keeps_high_gate_and_named_reports(self):
        run_root, _, result = self.run_scan(grype_status="7")
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertEqual(
            json.loads((run_root / "syft-args.json").read_text()),
            [f"docker-archive:{self.archive}", "-o", "syft-json=security/sbom.json"],
        )
        self.assertEqual(
            json.loads((run_root / "grype-args.json").read_text()),
            ["sbom:security/sbom.json", "--fail-on", "high", "-o", "json", "--file", "security/grype.json"],
        )
        self.assertTrue((run_root / "security" / "sbom.json").is_file())
        self.assertTrue((run_root / "security" / "grype.json").is_file())

    def test_only_the_runner_manual_input_can_report_findings(self):
        run_root, summary, result = self.run_scan(
            report_findings="true", event="workflow_dispatch", dispatch_input="true"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads((run_root / "grype-args.json").read_text()),
            ["sbom:security/sbom.json", "-o", "json", "--file", "security/grype.json"],
        )
        self.assertIn("Grype findings are report-only for this manual run.", result.stdout)
        self.assertIn("Grype findings are report-only for this manual run.", summary.read_text())

        cases = (
            {"repository": "someone-else/runner"},
            {"event": "push"},
            {"dispatch_input": "false"},
        )
        for values in cases:
            with self.subTest(values=values):
                run_root, _, result = self.run_scan(report_findings="true", **values)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("restricted to the runner repository manual bypass input", result.stdout)
                self.assertFalse((run_root / "syft-args.json").exists())
                self.assertFalse((run_root / "grype-args.json").exists())

    def test_scanner_errors_remain_fatal_during_manual_findings_exception(self):
        authorized = {"report_findings": "true", "event": "workflow_dispatch", "dispatch_input": "true"}
        with self.subTest(scanner="syft"):
            run_root, _, result = self.run_scan(**authorized, syft_status="11")
            self.assertEqual(result.returncode, 11, result.stderr)
            self.assertFalse((run_root / "grype-args.json").exists())
        with self.subTest(scanner="grype"):
            run_root, _, result = self.run_scan(**authorized, grype_status="13")
            self.assertEqual(result.returncode, 13, result.stderr)


if __name__ == "__main__":
    unittest.main()
