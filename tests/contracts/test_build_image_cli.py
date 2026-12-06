import os
from pathlib import Path
import subprocess
import tempfile
import unittest


BUILD = Path(__file__).resolve().parents[2] / "actions" / "build-image-cli" / "build.sh"


class BuildCliTests(unittest.TestCase):
    def test_failed_build_still_fails_when_diagnostics_are_saved(self):
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            docker = temporary / "docker"
            docker.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\nprintf 'Build stopped\\n' >&2\nexit 23\n")
            docker.chmod(0o755)
            log = temporary / "runner logs" / "build.log"
            metadata = temporary / "candidate" / "build-metadata.json"
            environment = os.environ | {
                "PATH": os.pathsep.join((directory, os.environ["PATH"])),
                "BUILD_CONTEXT": ".",
                "BUILD_FILE": "Dockerfile.worker",
                "BUILD_TARGET": "race-test",
                "BUILD_PLATFORMS": "linux/amd64",
                "BUILD_OUTPUT": "type=cacheonly",
                "BUILD_TAGS": "",
                "BUILD_LABELS": "org.example.description=preserve spaces",
                "BUILD_ARGS": "GIT_SHA=abc\nFEATURE=off",
                "BUILD_NO_CACHE_FILTER": "race-test",
                "BUILD_METADATA_FILE": str(metadata),
                "BUILD_LOG_FILE": str(log),
            }
            result = subprocess.run(["bash", str(BUILD)], env=environment, capture_output=True, text=True)
            self.assertEqual(result.returncode, 23)
            self.assertEqual(log.read_text(), result.stdout)
            self.assertIn("org.example.description=preserve spaces", log.read_text().splitlines())
            self.assertIn(str(metadata), log.read_text().splitlines())
            self.assertTrue(metadata.parent.is_dir())


if __name__ == "__main__":
    unittest.main()
