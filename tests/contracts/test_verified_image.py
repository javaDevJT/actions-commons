import hashlib
import json
import tempfile
import unittest
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "actions" / "verify-candidate"))
from verified_image import (  # noqa: E402
    ContractError, Registry, Run, checked_subject, main, promote, require_release_event, validate_release,
)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class RegistryFixture:
    def __init__(self):
        self.objects = {}
        self.configs = {}
        self.writes = []

    def subject(self, reference, architecture="amd64"):
        manifest = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:" + "1" * 64},
                               "layers": []}, separators=(",", ":")).encode()
        self.objects[reference] = manifest
        self.configs[reference] = json.dumps({"os": "linux", "architecture": architecture}).encode()
        return digest(manifest)

    def raw(self, reference):
        if reference not in self.objects:
            raise ContractError("Subject unavailable at the verified digest")
        return self.objects[reference]

    def config(self, reference):
        return self.configs[reference]

    def copy(self, source, destination):
        self.writes.append(destination)
        self.objects[destination] = self.objects[source]
        self.configs[destination] = self.configs[source]
        if ":" in destination:
            repository = destination.rsplit(":", 1)[0]
            addressed = f"{repository}@{digest(self.objects[source])}"
            self.objects[addressed] = self.objects[source]
            self.configs[addressed] = self.configs[source]


class VerificationTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.run_id = Run("owner/source", "7", "a" * 40, "17", "2")
        self.spec = [
            self.candidate("backend"),
            self.candidate("frontend"),
        ]

    def candidate(self, component, report=None, transport="oci-archive"):
        folder = self.root / component
        folder.mkdir(exist_ok=True)
        image = f"ghcr.io/owner/{component}"
        archive = b"archive-" + component.encode()
        (folder / "candidate.tar").write_bytes(archive)
        data = json.dumps({"schema_version": 1, "reports": {
            "linux/amd64": report if report is not None else {"matches": []},
        }}).encode()
        (folder / "grype.json").write_bytes(data)
        evidence = {
            "schema_version": 1, "repository": "owner/source", "repository_id": "7",
            "source_sha": "a" * 40, "run_id": "17", "run_attempt": "2",
            "component": component, "image": image, "platforms": ["linux/amd64"],
            "commons_sha": "c" * 40,
            "transport": transport, "archive_sha256": hashlib.sha256(archive).hexdigest(),
            "scans": [{"id": "grype", "status": "passed", "report_file": "grype.json",
                       "report_sha256": hashlib.sha256(data).hexdigest()}],
        }
        (folder / "evidence.json").write_text(json.dumps(evidence))
        return {"component": component, "image": image, "platforms": ["linux/amd64"], "aliases": ["latest"]}

    def replace(self, component, **overrides):
        path = self.root / component / "evidence.json"
        evidence = json.loads(path.read_text())
        path.write_text(json.dumps(evidence | overrides))

    def verify(self):
        return validate_release(self.root, self.spec, self.run_id, require_aliases=True)

    def test_verified_set_stages_both_subjects_before_aliases(self):
        registry = RegistryFixture()
        candidates = self.verify()
        for candidate in candidates:
            registry.subject(f"oci-archive:{candidate.archive}")
        result = promote(candidates, self.run_id, registry, lambda: None, self.root / "journal")
        self.assertEqual([entry["component"] for entry in result], ["backend", "frontend"])
        self.assertEqual(registry.writes, [
            "docker://ghcr.io/owner/backend:commons-candidate-17-2-backend",
            "docker://ghcr.io/owner/frontend:commons-candidate-17-2-frontend",
            "docker://ghcr.io/owner/backend:latest",
            "docker://ghcr.io/owner/frontend:latest",
        ])
        journal = [json.loads(line) for line in (self.root / "journal").read_text().splitlines()]
        self.assertEqual([row["status"] for row in journal],
                         ["attempted", "verified", "attempted", "verified"])

    def test_a_late_failed_scan_blocks_the_release_set(self):
        self.candidate("frontend", {"matches": [{"vulnerability": {"severity": "High"}}]})
        event = self.root / "event.json"
        event.write_text(json.dumps({"repository": {
            "full_name": self.run_id.repository, "id": self.run_id.repository_id,
            "default_branch": "main",
        }}))
        output = self.root / "output"
        environment = {
            "COMMONS_CANDIDATE_ROOT": str(self.root),
            "COMMONS_RELEASE_SET": json.dumps(self.spec),
            "COMMONS_SOURCE_SHA": self.run_id.source_sha,
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_EVENT_PATH": str(event),
            "GITHUB_OUTPUT": str(output),
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REPOSITORY": self.run_id.repository,
            "GITHUB_REPOSITORY_ID": self.run_id.repository_id,
            "GITHUB_RUN_ID": self.run_id.run_id,
            "GITHUB_RUN_ATTEMPT": self.run_id.run_attempt,
            "GITHUB_SHA": self.run_id.source_sha,
        }
        with patch.dict("os.environ", environment, clear=True), patch("sys.argv", ["publisher", "publish"]):
            with patch("verified_image.Registry") as registry:
                with self.assertRaisesRegex(ContractError, "blocking finding"):
                    main()
                registry.assert_not_called()
        self.assertFalse(output.exists(), "A rejected release must not emit publication evidence")

    def test_skipped_and_missing_scan_fail_closed(self):
        for scans in ([], [{"id": "grype", "status": "skipped"}]):
            with self.subTest(scans=scans):
                self.replace("frontend", scans=scans)
                with self.assertRaises(ContractError):
                    self.verify()

    def test_wrong_source_run_attempt_cannot_be_published(self):
        for field, wrong in [("source_sha", "b"*40), ("run_id", "18"),
                             ("run_attempt", "1"), ("repository_id", "8")]:
            with self.subTest(field=field):
                self.candidate("frontend")
                self.replace("frontend", **{field: wrong})
                with self.assertRaisesRegex(ContractError, field):
                    self.verify()

    def test_missing_second_platform_report_blocks_the_release(self):
        platforms = ["linux/amd64", "linux/arm64"]
        self.spec[-1]["platforms"] = platforms
        self.replace("frontend", platforms=platforms)
        with self.assertRaisesRegex(ContractError, "every required platform"):
            self.verify()

    def test_finding_on_later_platform_blocks_the_release(self):
        platforms = ["linux/amd64", "linux/arm64"]
        self.spec[-1]["platforms"] = platforms
        report = json.dumps({"schema_version": 1, "reports": {
            "linux/amd64": {"matches": []},
            "linux/arm64": {"matches": [{"vulnerability": {"severity": "Critical"}}]},
        }}).encode()
        (self.root / "frontend" / "grype.json").write_bytes(report)
        self.replace("frontend", platforms=platforms, scans=[{
            "id": "grype", "status": "passed", "report_file": "grype.json",
            "report_sha256": hashlib.sha256(report).hexdigest(),
        }])
        with self.assertRaisesRegex(ContractError, "blocking finding for linux/arm64"):
            self.verify()

    def test_changed_archive_bytes_fail_validation(self):
        (self.root / "frontend" / "candidate.tar").write_bytes(b"something else")
        with self.assertRaisesRegex(ContractError, "archive checksum mismatch"):
            self.verify()

    def test_wrong_image_platform_causes_zero_registry_writes(self):
        registry = RegistryFixture()
        candidates = self.verify()
        registry.subject(f"oci-archive:{candidates[0].archive}")
        registry.subject(f"oci-archive:{candidates[1].archive}", "arm64")
        with self.assertRaisesRegex(ContractError, "platform set"):
            promote(candidates, self.run_id, registry, lambda: None, self.root / "journal")
        self.assertEqual(registry.writes, [])

    def test_registry_digest_swap_cannot_be_promoted(self):
        registry = RegistryFixture()
        expected = "sha256:" + "f" * 64
        registry.subject("docker://ghcr.io/owner/backend@" + expected)
        with self.assertRaisesRegex(ContractError, "scanned digest"):
            checked_subject(registry, "docker://ghcr.io/owner/backend@" + expected,
                            ("linux/amd64",), expected)
        self.assertEqual(registry.writes, [])
    def test_registry_copy_retries_with_digest_preservation(self):
        authfile = self.root / "auth.json"
        source = "docker://ghcr.io/owner/backend@sha256:" + "f" * 64
        destination = "docker://ghcr.io/owner/backend:main"
        with patch.object(Registry, "run") as run:
            Registry(authfile).copy(source, destination)
        run.assert_called_once_with(
            "copy", "--authfile", str(authfile), "--all", "--preserve-digests",
            "--retry-times", "3", source, destination,
        )

    def test_branch_drift_after_staging_stops_every_alias(self):
        candidates = self.verify()
        registry = RegistryFixture()
        for candidate in candidates:
            registry.subject(f"oci-archive:{candidate.archive}")
        calls = iter((True, False))

        def assert_head():
            if not next(calls):
                raise ContractError("Branch advanced")

        with self.assertRaisesRegex(ContractError, "Branch advanced"):
            promote(candidates, self.run_id, registry, assert_head, self.root / "journal")
        self.assertEqual(len(registry.writes), 2)
        self.assertTrue(all(":commons-candidate-" in write for write in registry.writes))

    def test_workflow_run_requires_exact_approved_upstream(self):
        payload = self.root / "event.json"
        payload.write_text(json.dumps({
            "repository": {"id": 7, "full_name": "Owner/source", "default_branch": "main"},
            "workflow_run": {"head_repository": {"id": 7}, "head_branch": "main",
                             "head_sha": "a" * 40, "conclusion": "success",
                             "event": "push", "workflow_id": 99, "id": 10, "run_attempt": 3},
        }))
        settings = {"GITHUB_EVENT_NAME": "workflow_run", "GITHUB_REF": "refs/heads/main",
                    "GITHUB_EVENT_PATH": str(payload)}
        with patch.dict("os.environ", settings):
            branch, evidence_run = require_release_event(self.run_id, "99")
            self.assertEqual(branch, "main")
            self.assertEqual((evidence_run.run_id, evidence_run.run_attempt), ("10", "3"))
            with self.assertRaisesRegex(ContractError, "run_id"):
                validate_release(self.root, self.spec, evidence_run)
            for component in ("backend", "frontend"):
                self.replace(component, run_id="10", run_attempt="3")
            self.assertEqual(len(validate_release(self.root, self.spec, evidence_run)), 2)
            with self.assertRaisesRegex(ContractError, "configured successful"):
                require_release_event(self.run_id, "100")

    def test_pull_request_cannot_publish(self):
        with patch.dict("os.environ", {"GITHUB_EVENT_NAME": "pull_request_target"}):
            with self.assertRaisesRegex(ContractError, "cannot publish"):
                require_release_event(self.run_id)


if __name__ == "__main__":
    unittest.main()
