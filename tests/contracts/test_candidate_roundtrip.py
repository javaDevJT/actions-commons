import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PRODUCER = ROOT / "actions" / "build-candidate" / "candidate.py"
sys.path.insert(0, str(ROOT / "actions" / "verify-candidate"))
from verified_image import Run, validate_release


@unittest.skipUnless(PRODUCER.is_file(), "candidate producer is not present")
class CandidateRoundTrip(unittest.TestCase):
    def test_producer_evidence_satisfies_consumer_for_both_transports(self):
        source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        platforms = ["linux/amd64", "linux/arm64"]
        image = "ghcr.io/example/commons"
        for transport in ("oci-archive", "registry"):
            with self.subTest(transport=transport), tempfile.TemporaryDirectory() as temp:
                scratch = Path(temp)
                outputs = scratch / "outputs"
                outputs.touch()
                environment = os.environ | {
                    "PHASE": "prepare", "SOURCE_ROOT": str(ROOT), "SOURCE_SHA": source,
                    "CALLER_SHA": source, "REPOSITORY": "Example/commons", "REPOSITORY_ID": "21",
                    "RUN_ID": "22", "RUN_ATTEMPT": "1", "COMPONENT": "fixture",
                    "IMAGE": image, "PLATFORMS": ",".join(platforms), "COMMONS_SHA": source,
                    "TRANSPORT": transport, "CONTEXT": "tests/fixtures/container",
                    "DOCKERFILE": "tests/fixtures/container/Dockerfile", "RUNNER_TEMP": temp,
                    "GITHUB_OUTPUT": str(outputs),
                }
                subprocess.run([sys.executable, str(PRODUCER)], env=environment, check=True)
                prepared = dict(line.split("=", 1) for line in outputs.read_text().splitlines())
                candidate_dir = Path(prepared["candidate_directory"])
                report = candidate_dir / "grype.json"
                report.write_text(json.dumps({
                    "schema_version": 1, "reports": {platform: {"matches": []} for platform in platforms},
                }))
                archive = candidate_dir / "candidate.tar"
                if transport == "oci-archive":
                    archive.write_bytes(b"candidate contract fixture")
                else:
                    self.assertFalse(archive.exists())
                digest = "sha256:" + "a" * 64
                environment.update(PHASE="record", CANDIDATE_DIRECTORY=str(candidate_dir),
                                   GRYPE_REPORT=str(report), ARCHIVE=str(archive), DIGEST=digest)
                subprocess.run([sys.executable, str(PRODUCER)], env=environment, check=True)
                candidate_dir.rename(scratch / "fixture")
                [candidate] = validate_release(
                    scratch, [{"component": "fixture", "image": image, "platforms": platforms}],
                    Run("example/commons", "21", source, "22", "1"),
                )
                self.assertEqual(candidate.platforms, tuple(platforms))
                self.assertEqual(candidate.digest, digest if transport == "registry" else None)


if __name__ == "__main__":
    unittest.main()
