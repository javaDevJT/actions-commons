import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCAN_SCRIPT = ROOT / "actions" / "gitleaks" / "scan.sh"


class GitleaksProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.workspace = self.root / "workspace"
        self.source = self.workspace / "source"
        self.runner_temp = self.root / "runner-temp"
        self.workspace.mkdir()
        self.runner_temp.mkdir()
        self.source.mkdir()
        self.output = self.runner_temp / "github-output"
        self.capture = self.runner_temp / "scanner-capture.json"
        self.scanner = self.runner_temp / "fake-gitleaks"
        self.scanner.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "def value(flag):\n"
            "    return args[args.index(flag) + 1] if flag in args else None\n"
            "report = next((arg.split('=', 1)[1] for arg in args if arg.startswith('--report-path=')), value('--report-path'))\n"
            "findings = os.environ.get('SCANNER_FINDINGS') == 'true'\n"
            "config = value('--config')\n"
            "ignore = value('--gitleaks-ignore-path')\n"
            "record = {'args': args, 'cwd': os.getcwd(),\n"
            "          'config': pathlib.Path(config).read_text() if config else None,\n"
            "          'ignore': pathlib.Path(ignore).read_text() if ignore else None}\n"
            "pathlib.Path(report).write_text(json.dumps([{'RuleID': 'fixture-rule', 'File': 'sample.txt'}] if findings else []) + '\\n')\n"
            "pathlib.Path(os.environ['SCANNER_CAPTURE']).write_text(json.dumps(record))\n"
            "sys.exit(1 if findings and '--exit-code=1' in args else 0)\n"
        )
        self.scanner.chmod(0o700)

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.source), *args], text=True
        ).strip()

    def init_repo(self):
        subprocess.run(["git", "-C", str(self.source), "init", "-b", "main"], check=True, capture_output=True)
        self.git("config", "user.name", "Gitleaks contract")
        self.git("config", "user.email", "gitleaks-contract@example.invalid")

    def commit_all(self, message):
        self.git("add", "--all")
        self.git("commit", "-m", message)
        return self.git("rev-parse", "HEAD")

    def run_scan(
        self,
        profile,
        *,
        event="push",
        scan_head="",
        base="",
        before="",
        enrollment_commit="",
        findings_gate="report",
        findings=False,
    ):
        env = os.environ.copy()
        env.update(
            {
                "GITHUB_WORKSPACE": str(self.workspace),
                "RUNNER_TEMP": str(self.runner_temp),
                "GITHUB_OUTPUT": str(self.output),
                "SCANNER_CAPTURE": str(self.capture),
                "EVENT_NAME": event,
                "SCAN_HEAD_SHA": scan_head,
                "PR_BASE_SHA": base,
                "PUSH_BEFORE_SHA": before,
                "ENROLLMENT_COMMIT": enrollment_commit,
                "SCANNER_FINDINGS": "true" if findings else "false",
            }
        )
        return subprocess.run(
            [
                "bash",
                str(SCAN_SCRIPT),
                str(self.scanner),
                "source",
                str(self.runner_temp / "gitleaks-raw.json"),
                profile,
                findings_gate,
            ],
            env=env,
            text=True,
            capture_output=True,
        )

    def capture_json(self):
        return json.loads(self.capture.read_text())

    def test_action_exposes_fixed_policy_and_gate_inputs(self):
        action = (ROOT / "actions" / "gitleaks" / "action.yml").read_text()
        self.assertIn("policy_profile:", action)
        self.assertIn("default: all-history", action)
        self.assertIn("enrollment_commit:", action)
        self.assertIn("ENROLLMENT_COMMIT: ${{ inputs.enrollment_commit }}", action)
        self.assertIn("findings_gate:", action)
        self.assertIn("default: report", action)
        self.assertIn("FINDINGS_GATE: ${{ inputs.findings_gate }}", action)
        self.assertIn('"$FINDINGS_GATE"', action)

    def test_arbitrary_policy_profile_is_rejected(self):
        result = self.run_scan("$(touch should-not-run)")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unsupported Gitleaks policy profile", result.stderr)
        self.assertFalse(self.capture.exists())

    def test_history_profiles_keep_distinct_git_ref_scopes(self):
        self.init_repo()
        (self.source / "sample.txt").write_text("fixture\n")
        self.commit_all("fixture")

        all_history = self.run_scan("all-history")
        self.assertEqual(all_history.returncode, 0, all_history.stderr)
        self.assertIn("--log-opts=--all", self.capture_json()["args"])

        gitleaks_default = self.run_scan("gitleaks-default")
        self.assertEqual(gitleaks_default.returncode, 0, gitleaks_default.stderr)
        args = self.capture_json()["args"]
        self.assertIn("git", args)
        self.assertNotIn("--log-opts=--all", args)
        self.assertFalse(any(arg.startswith("--log-opts=") for arg in args))

    def test_event_range_uses_trusted_base_policy_and_merge_base(self):
        self.init_repo()
        (self.source / "sample.txt").write_text("before enrollment\n")
        enrollment = self.commit_all("enrollment")
        (self.source / ".gitleaks.toml").write_text("# base policy\n[extend]\nuseDefault = true\n")
        (self.source / ".gitleaksignore").write_text("base-ignore-token\n")
        (self.source / "sample.txt").write_text("before\n")
        base = self.commit_all("base")
        (self.source / ".gitleaks.toml").write_text("# head policy\n[extend]\nuseDefault = true\n")
        (self.source / ".gitleaksignore").write_text("head-ignore-token\n")
        (self.source / "sample.txt").write_text("after\n")
        head = self.commit_all("head")

        result = self.run_scan(
            "event-range",
            event="pull_request",
            scan_head=head,
            base=base,
            enrollment_commit=enrollment,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.capture_json()
        self.assertIn(f"--log-opts=--full-history -m {base}..{head}", record["args"])
        self.assertNotIn(f"--log-opts=--full-history -m {enrollment}..{head}", record["args"])
        self.assertIn("# base policy", record["config"])
        self.assertNotIn("# head policy", record["config"])
        self.assertEqual(record["ignore"], "base-ignore-token\n")
        self.assertIn("--ignore-gitleaks-allow", record["args"])
        self.assertIn("--exit-code=0", record["args"])

    def test_enrollment_commit_scans_only_new_history_for_schedule_and_dispatch(self):
        self.init_repo()
        (self.source / ".gitleaks.toml").write_text("# enrollment policy\n[extend]\nuseDefault = true\n")
        (self.source / ".gitleaksignore").write_text("enrollment-ignore-token\n")
        (self.source / "sample.txt").write_text("enrolled\n")
        enrollment = self.commit_all("enrollment")
        (self.source / ".gitleaks.toml").write_text("# current policy\n[extend]\nuseDefault = true\n")
        (self.source / ".gitleaksignore").write_text("current-ignore-token\n")
        (self.source / "sample.txt").write_text("new history\n")
        head = self.commit_all("new history")

        for event in ("schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                result = self.run_scan(
                    "event-range",
                    event=event,
                    scan_head=head,
                    enrollment_commit=enrollment,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                record = self.capture_json()
                self.assertIn(f"--log-opts=--full-history -m {enrollment}..{head}", record["args"])
                self.assertIn("# enrollment policy", record["config"])
                self.assertNotIn("# current policy", record["config"])
                self.assertEqual(record["ignore"], "enrollment-ignore-token\n")

    def test_event_range_without_enrollment_keeps_existing_snapshot_behavior(self):
        self.init_repo()
        (self.source / ".gitleaks.toml").write_text("# current policy\n[extend]\nuseDefault = true\n")
        (self.source / "sample.txt").write_text("fixture\n")
        head = self.commit_all("head")
        result = self.run_scan("event-range", event="schedule", scan_head=head)
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.capture_json()
        self.assertIn("dir", record["args"])
        self.assertFalse(any(arg.startswith("--log-opts=") for arg in record["args"]))
        self.assertIn("# current policy", record["config"])

    def test_enrollment_commit_must_be_valid_and_ancestor_for_schedule_and_dispatch(self):
        self.init_repo()
        (self.source / "sample.txt").write_text("base\n")
        enrollment = self.commit_all("enrollment")
        self.git("checkout", "-b", "unrelated")
        (self.source / "sample.txt").write_text("unrelated\n")
        unrelated = self.commit_all("unrelated history")
        self.git("checkout", "main")
        (self.source / "sample.txt").write_text("main head\n")
        head = self.commit_all("main head")

        for event in ("schedule", "workflow_dispatch"):
            for commit, expected_error in (
                ("not-a-commit", "enrollment commit is invalid"),
                ("f" * 40, "enrollment commit is unavailable"),
                (unrelated, "does not descend from Gitleaks enrollment"),
            ):
                with self.subTest(event=event, commit=commit):
                    result = self.run_scan(
                        "event-range",
                        event=event,
                        scan_head=head,
                        enrollment_commit=commit,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(expected_error, result.stderr)
                    self.assertFalse(self.capture.exists())

    def test_enrollment_input_does_not_override_pull_request_or_push_ranges(self):
        self.init_repo()
        (self.source / "sample.txt").write_text("initial\n")
        enrollment = self.commit_all("enrollment")
        (self.source / "sample.txt").write_text("before push\n")
        before = self.commit_all("before push")
        (self.source / "sample.txt").write_text("pushed head\n")
        head = self.commit_all("push head")

        result = self.run_scan(
            "event-range",
            event="push",
            scan_head=head,
            before=before,
            enrollment_commit=enrollment,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.capture_json()["args"]
        self.assertIn(f"--log-opts=--full-history -m {before}..{head}", args)
        self.assertNotIn(f"--log-opts=--full-history -m {enrollment}..{head}", args)

    def test_website_snapshot_exception_requires_exact_file_fingerprint(self):
        self.init_repo()
        payload = b"fixture data\nreviewed token\n"
        relative_path = "fixtures/proof.txt"
        target = self.source / relative_path
        target.parent.mkdir()
        target.write_bytes(payload)
        manifest = self.source / ".github" / "gitleaks-snapshot.tsv"
        manifest.parent.mkdir()
        fingerprint = hashlib.sha256(payload).hexdigest()
        manifest.write_text(f"{fingerprint}\t{relative_path}\tgeneric-api-key\t2\n")
        head = self.commit_all("website fixture")

        result = self.run_scan(
            "website-snapshot", event="workflow_dispatch", scan_head=head
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.capture_json()
        self.assertIn("dir", record["args"])
        self.assertIn(f"{relative_path}:generic-api-key:2", record["ignore"])
        self.assertEqual(Path(record["cwd"]).name, "source")
        self.assertIn("--ignore-gitleaks-allow", record["args"])

    def test_direct_findings_gate_fails_the_scan_step(self):
        self.init_repo()
        (self.source / "sample.txt").write_text("fixture\n")
        self.commit_all("fixture")

        result = self.run_scan(
            "gitleaks-default", findings_gate="step", findings=True
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("--exit-code=1", self.capture_json()["args"])
        self.assertIn("Gitleaks finding rule=fixture-rule file=sample.txt line=?", result.stdout)

    def test_report_findings_gate_leaves_outcome_for_sanitizer(self):
        self.init_repo()
        (self.source / "sample.txt").write_text("fixture\n")
        self.commit_all("fixture")

        result = self.run_scan("all-history", findings=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--exit-code=0", self.capture_json()["args"])
        report = json.loads((self.runner_temp / "gitleaks-raw.json").read_text())
        self.assertEqual(len(report), 1)

    def test_event_profile_rejects_a_mismatched_checkout(self):
        self.init_repo()
        (self.source / "sample.txt").write_text("fixture\n")
        head = self.commit_all("fixture")
        result = self.run_scan("event-range", event="push", scan_head="0" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match the event source commit", result.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD"), head)


if __name__ == "__main__":
    unittest.main()
