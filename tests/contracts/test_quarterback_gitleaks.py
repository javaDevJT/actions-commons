import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCAN = ROOT / "actions" / "scan-quarterback-gitleaks" / "scan.sh"


class QuarterbackGitleaksActionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.workspace = self.root / "workspace"
        self.runner_temp = self.root / "runner-temp"
        self.workspace.mkdir()
        self.runner_temp.mkdir()
        self.tools = self.runner_temp / "qb-release-tools"
        self.tools.mkdir()
        self.config = self.workspace / ".gitleaks.toml"
        self.config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
        self.report = self.runner_temp / "quarterback-security" / "gitleaks.json"
        self.event = self.root / "event.json"
        self.capture = self.root / "gitleaks-argv.json"
        self.binary = self.tools / "gitleaks"
        self.binary.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['--version']:\n"
            "    print('gitleaks version 8.30.0')\n"
            "    raise SystemExit(0)\n"
            "report = args[args.index('--report-path') + 1]\n"
            "pathlib.Path(report).write_text('[]\\n', encoding='utf-8')\n"
            "pathlib.Path(os.environ['GITLEAKS_CAPTURE']).write_text(json.dumps(args), encoding='utf-8')\n"
        )
        self.binary.chmod(0o700)
        subprocess.run(["git", "init", "--quiet", "-b", "main", str(self.workspace)], check=True)
        subprocess.run(["git", "-C", str(self.workspace), "config", "user.name", "CI test"], check=True)
        subprocess.run(["git", "-C", str(self.workspace), "config", "user.email", "ci-test@example.invalid"], check=True)

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.workspace), *args], text=True).strip()

    def commit(self, content):
        (self.workspace / "source.txt").write_text(content, encoding="utf-8")
        self.git("add", "source.txt")
        self.git("commit", "-m", "fixture")
        return self.git("rev-parse", "HEAD")

    def run_scan(self, *, event_name, event, sha, version="8.30.0"):
        self.event.write_text(json.dumps(event), encoding="utf-8")
        environment = os.environ.copy()
        environment.update(
            {
                "GITLEAKS_BIN": str(self.binary),
                "GITLEAKS_VERSION": version,
                "GITLEAKS_CONFIG": str(self.config),
                "GITLEAKS_REPORT": str(self.report),
                "GITLEAKS_CAPTURE": str(self.capture),
                "GITHUB_WORKSPACE": str(self.workspace),
                "RUNNER_TEMP": str(self.runner_temp),
                "GITHUB_EVENT_NAME": event_name,
                "GITHUB_EVENT_PATH": str(self.event),
                "GITHUB_SHA": sha,
            }
        )
        return subprocess.run(
            ["bash", str(SCAN)], cwd=self.workspace, env=environment,
            text=True, capture_output=True,
        )

    @unittest.skipUnless(shutil.which("node"), "Node is required by the trusted build's event parser")
    def test_push_uses_the_checked_out_full_history_merge_range_and_raw_report_path(self):
        before = self.commit("base\n")
        after = self.commit("head\n")
        result = self.run_scan(
            event_name="push", event={"before": before, "after": after}, sha=after
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.capture.read_text(encoding="utf-8"))
        self.assertEqual(args[:7], ["git", "--config", str(self.config), "--redact", "--verbose", "--exit-code", "2"])
        self.assertIn(f"--log-opts=--full-history -m {before}..{after}", args)
        self.assertEqual(args[args.index("--report-path") + 1], str(self.report))
        self.assertEqual(json.loads(self.report.read_text(encoding="utf-8")), [])

    def test_schedule_keeps_versioned_full_history_default_and_exact_version(self):
        head = self.commit("history\n")
        result = self.run_scan(event_name="schedule", event={}, sha=head)
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.capture.read_text(encoding="utf-8"))
        self.assertNotIn("--log-opts", " ".join(args))
        self.assertIn("--log-level", args)
        self.assertEqual(args[args.index("--log-level") + 1], "debug")

    def test_wrong_version_fails_before_scanning(self):
        head = self.commit("history\n")
        result = self.run_scan(event_name="schedule", event={}, sha=head, version="8.30.1")
        self.assertEqual(result.returncode, 2)
        self.assertIn("pinned to version 8.30.0", result.stderr)
        self.assertFalse(self.capture.exists())


if __name__ == "__main__":
    unittest.main()
