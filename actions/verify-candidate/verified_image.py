"""Verify scan evidence and promote only the exact approved image subjects."""

import argparse
import hashlib
import itertools
import json
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, replace
from pathlib import Path


class ContractError(ValueError):
    """A candidate or release request failed validation."""


SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z", re.ASCII)
IMAGE = re.compile(r"ghcr\.io/[a-z0-9-]+/[a-z0-9]+(?:[._-]+[a-z0-9]+)*\Z", re.ASCII)
PLATFORM = re.compile(r"linux/[a-z0-9]+(?:/v[1-9][0-9]*)?\Z", re.ASCII)
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z", re.ASCII)
SHA = re.compile(r"[0-9a-f]{40}\Z", re.ASCII)
ID = re.compile(r"[1-9][0-9]*\Z", re.ASCII)
COMMONS_STAGE = "commons-candidate-"
EXPECTED_SCAN = "grype"


def require(condition, message):
    if not condition:
        raise ContractError(message)


def checked(pattern, value, what):
    require(isinstance(value, str) and pattern.fullmatch(value), f"Invalid {what}")
    return value


def load_json(path, limit):
    require(path.is_file() and not path.is_symlink(), f"Missing regular file {path.name}")
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    require(len(data) <= limit, f"{path.name} exceeds its size limit")
    return json.loads(data)


def checksum(path):
    require(path.is_file() and not path.is_symlink(), f"Missing regular file {path.name}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@dataclass(frozen=True)
class Run:
    repository: str
    repository_id: str
    source_sha: str
    run_id: str
    run_attempt: str

    @classmethod
    def from_env(cls, source_sha):
        repository = os.environ["GITHUB_REPOSITORY"].lower()
        checked(IMAGE, "ghcr.io/" + repository, "caller repository")
        return cls(
            repository,
            checked(ID, os.environ["GITHUB_REPOSITORY_ID"], "caller repository ID"),
            checked(SHA, source_sha, "source SHA"),
            checked(ID, os.environ["GITHUB_RUN_ID"], "run ID"),
            checked(ID, os.environ["GITHUB_RUN_ATTEMPT"], "run attempt"),
        )


@dataclass(frozen=True)
class Candidate:
    component: str
    image: str
    platforms: tuple
    aliases: tuple
    digest: str | None
    archive: Path | None


def scan_passed(path, expected_hash, platforms):
    checked(SHA256, expected_hash, "scan report checksum")
    report = load_json(path, 32 * 1024 * 1024)
    require(checksum(path) == expected_hash, "Scan report checksum mismatch")
    require(isinstance(report, dict) and type(report.get("schema_version")) is int
            and report["schema_version"] == 1, "Unsupported Grype report schema")
    reports = report.get("reports")
    require(isinstance(reports, dict) and set(reports) == set(platforms),
            "Expected one Grype report for every required platform")
    for platform, platform_report in reports.items():
        matches = platform_report.get("matches") if isinstance(platform_report, dict) else None
        require(isinstance(matches, list), "Grype report has no matches array")
        for match in matches:
            finding = match.get("vulnerability") if isinstance(match, dict) else None
            severity = finding.get("severity") if isinstance(finding, dict) else None
            require(isinstance(severity, str), "Grype finding has no severity")
            severity = severity.lower()
            require(severity in {"unknown", "negligible", "low", "medium", "high", "critical"},
                    "Grype finding has an unrecognized severity")
            require(severity not in {"high", "critical"}, f"Grype report contains a blocking finding for {platform}")


def platform_set(platforms):
    require(isinstance(platforms, list) and 1 <= len(platforms) <= 8,
            "Expected a nonempty bounded platform list")
    result = tuple(checked(PLATFORM, p, "platform") for p in platforms)
    require(len(set(result)) == len(result), "Duplicate platform")
    return result


def validate_release(root, specifications, run, *, require_aliases=False):
    """Validate the entire requested release set before touching the registry."""
    require(isinstance(specifications, list) and 1 <= len(specifications) <= 16,
            "Expected a nonempty bounded release set")
    require(root.is_dir() and not root.is_symlink(), "Candidate root is not a regular directory")
    candidates = []
    components = set()
    destinations = set()
    for spec in specifications:
        require(isinstance(spec, dict), "Expected a release component object")
        component = checked(SLUG, spec.get("component"), "component name")
        require(len(component) <= 64 and component not in components, "Repeated or oversized component")
        components.add(component)
        image = checked(IMAGE, spec.get("image"), "GHCR image")
        require(image.split("/")[1] == run.repository.split("/")[0],
                "Image is outside the caller's GHCR namespace")
        platforms = platform_set(spec.get("platforms"))
        aliases = spec.get("aliases", [])
        require(isinstance(aliases, list) and len(aliases) <= 16, "Invalid alias list")
        require(not require_aliases or aliases, "A publisher requires at least one explicit alias")
        for alias in aliases:
            checked(TAG, alias, "release alias")
            require(not alias.startswith(("candidate-", COMMONS_STAGE)), "Alias uses a staging prefix")
            require((image, alias) not in destinations, "Duplicate image alias in release set")
            destinations.add((image, alias))

        directory = root / component
        require(directory.is_dir() and not directory.is_symlink(), "Missing candidate directory")
        evidence = load_json(directory / "evidence.json", 128 * 1024)
        require(isinstance(evidence, dict) and type(evidence.get("schema_version")) is int
                and evidence["schema_version"] == 1, "Unsupported evidence schema")
        bindings = {
            "repository": run.repository, "repository_id": run.repository_id,
            "source_sha": run.source_sha, "run_id": run.run_id,
            "run_attempt": run.run_attempt, "component": component, "image": image,
        }
        for field, expected in bindings.items():
            require(evidence.get(field) == expected, f"Evidence does not match the expected {field}")
        checked(SHA, evidence.get("commons_sha"), "resolved commons SHA")
        require(set(platform_set(evidence.get("platforms"))) == set(platforms),
                "Evidence platform set does not match the release")
        scans = evidence.get("scans")
        require(isinstance(scans, list) and len(scans) == 1 and isinstance(scans[0], dict),
                "Missing the required scan gate")
        scan = scans[0]
        require(scan.get("id") == EXPECTED_SCAN and scan.get("status") == "passed"
                and scan.get("report_file") == "grype.json", "Required Grype scan did not pass")
        scan_passed(directory / "grype.json", scan.get("report_sha256"), platforms)

        archive, digest = None, None
        if evidence.get("transport") == "oci-archive":
            archive = directory / "candidate.tar"
            expected = checked(SHA256, evidence.get("archive_sha256"), "archive checksum")
            require(checksum(archive) == expected, "OCI archive checksum mismatch")
        elif evidence.get("transport") == "registry":
            digest = checked(DIGEST, evidence.get("digest"), "scanned image digest")
        else:
            raise ContractError("Unsupported candidate transport")
        candidates.append(Candidate(component, image, platforms, tuple(aliases), digest, archive))
    return candidates


class RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ContractError("GitHub ref lookup redirected")


def require_release_event(run, source_workflow_id=""):
    event = os.environ["GITHUB_EVENT_NAME"]
    require(event in {"push", "schedule", "workflow_dispatch", "workflow_run"},
            "This event cannot publish images")
    payload = load_json(Path(os.environ["GITHUB_EVENT_PATH"]), 25 * 1024 * 1024)
    require(isinstance(payload, dict) and isinstance(payload.get("repository"), dict),
            "Event has no caller repository")
    repo = payload["repository"]
    require(isinstance(repo.get("full_name"), str) and repo["full_name"].lower() == run.repository
            and str(repo.get("id")) == run.repository_id, "Event repository does not match the caller")
    branch = repo.get("default_branch")
    require(isinstance(branch, str) and branch and os.environ["GITHUB_REF"] == f"refs/heads/{branch}",
            "Publication requires the caller's default branch")
    evidence_run = run
    if event == "workflow_run":
        expected_id = checked(ID, source_workflow_id, "trusted upstream workflow ID")
        upstream = payload.get("workflow_run")
        require(isinstance(upstream, dict) and isinstance(upstream.get("head_repository"), dict),
                "Missing upstream workflow identity")
        require(upstream.get("conclusion") == "success" and upstream.get("head_sha") == run.source_sha
                and upstream.get("head_branch") == branch and upstream.get("event") == "push"
                and str(upstream["head_repository"].get("id")) == run.repository_id
                and str(upstream.get("workflow_id")) == expected_id,
                "Upstream is not the configured successful default-branch push")
        evidence_run = replace(
            run,
            run_id=checked(ID, str(upstream.get("id")), "upstream run ID"),
            run_attempt=checked(ID, str(upstream.get("run_attempt")), "upstream run attempt"),
        )
    else:
        require(os.environ["GITHUB_SHA"] == run.source_sha,
                "Publish source differs from the caller's event SHA")
    return branch, evidence_run


def github_head(run, branch, token):
    branch_path = urllib.parse.quote(branch, safe="")
    request = urllib.request.Request(
        f"https://api.github.com/repos/{run.repository}/git/ref/heads/{branch_path}",
        headers={"Accept": "application/vnd.github+json", "Authorization": f"Bearer {token}"},
    )
    with urllib.request.build_opener(RejectRedirect).open(request, timeout=30) as response:
        payload = json.load(response)
    require(payload.get("ref") == f"refs/heads/{branch}" and
            payload.get("object", {}).get("sha") == run.source_sha,
            "Default-branch head differs from the verified source")


class Registry:
    def __init__(self, authfile):
        self.authfile = str(authfile)

    @staticmethod
    def run(*args, stdin=None, capture=False):
        result = subprocess.run(["skopeo", *args], input=stdin,
                                stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                                check=False, timeout=1800)
        require(result.returncode == 0, f"skopeo {args[0]} failed")
        return result.stdout

    def login(self, username, token):
        self.run("login", "--authfile", self.authfile, "--username", username,
                 "--password-stdin", "ghcr.io", stdin=(token + "\n").encode())

    def raw(self, reference):
        return self.run("inspect", "--authfile", self.authfile, "--raw", reference, capture=True)

    def config(self, reference):
        return self.run("inspect", "--authfile", self.authfile, "--config", reference, capture=True)

    def copy(self, source, destination):
        self.run("copy", "--authfile", self.authfile, "--all", "--preserve-digests",
                 "--retry-times", "3", source, destination)


def checked_subject(registry, reference, platforms, digest=None):
    raw = registry.raw(reference)
    actual = "sha256:" + hashlib.sha256(raw).hexdigest()
    require(digest is None or actual == digest, "Registry subject does not match the scanned digest")
    subject = json.loads(raw)
    require(isinstance(subject, dict), "Invalid registry manifest")
    if isinstance(subject.get("manifests"), list):
        descriptors = [item.get("platform", {}) for item in subject["manifests"]]
    else:
        require(len(platforms) == 1 and "config" in subject, "Missing expected multi-platform index")
        descriptors = [json.loads(registry.config(reference))]
    available = set()
    for platform in descriptors:
        if platform.get("os") == "unknown" and platform.get("architecture") == "unknown":
            continue  # OCI attestation descriptors have no runtime platform.
        require(platform.get("os") == "linux" and platform.get("architecture"),
                "Registry subject contains an unexpected runtime platform")
        name = f"linux/{platform['architecture']}"
        if platform.get("variant") and f"{name}/{platform['variant']}" in platforms:
            name += "/" + platform["variant"]
        available.add(name)
    require(available == set(platforms), "Registry platform set differs from evidence")
    return actual


def promote(candidates, run, registry, assert_head, journal_path):
    """Stage all verified sources before issuing the first release alias write."""
    # For the offline transport, inspect the verified local archive before staging.
    ready = []
    for candidate in candidates:
        source = (f"oci-archive:{candidate.archive}" if candidate.archive
                  else f"docker://{candidate.image}@{candidate.digest}")
        digest = checked_subject(registry, source, candidate.platforms, candidate.digest)
        ready.append((candidate, source, digest))

    assert_head()
    for candidate, source, digest in ready:
        if candidate.archive:
            stage = f"docker://{candidate.image}:{COMMONS_STAGE}{run.run_id}-{run.run_attempt}-{candidate.component}"
            registry.copy(source, stage)
        checked_subject(registry, f"docker://{candidate.image}@{digest}", candidate.platforms, digest)

    def record(handle, candidate, alias, digest, status):
        handle.write(json.dumps({"image": candidate.image, "alias": alias,
                                 "digest": digest, "status": status}) + "\n")
        handle.flush()

    with journal_path.open("x") as journal:
        for candidate, _, digest in ready:
            for alias in candidate.aliases:
                assert_head()
                destination = f"docker://{candidate.image}:{alias}"
                record(journal, candidate, alias, digest, "attempted")
                registry.copy(f"docker://{candidate.image}@{digest}", destination)
                checked_subject(registry, destination, candidate.platforms, digest)
                record(journal, candidate, alias, digest, "verified")
    return [
        {"component": candidate.component, "image": candidate.image, "digest": digest,
         "aliases": list(candidate.aliases)}
        for candidate, _, digest in ready
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["verify", "publish"])
    args = parser.parse_args()
    publish = args.mode == "publish"
    run = Run.from_env(os.environ["COMMONS_SOURCE_SHA"])
    evidence_run = run
    if publish:
        branch, evidence_run = require_release_event(run, os.environ.get("COMMONS_SOURCE_WORKFLOW_ID", ""))
    candidates = validate_release(Path(os.environ["COMMONS_CANDIDATE_ROOT"]),
                                  json.loads(os.environ["COMMONS_RELEASE_SET"]), evidence_run,
                                  require_aliases=publish)
    payload = [{"component": item.component, "image": item.image} for item in candidates]
    if publish:
        token = os.environ["COMMONS_GITHUB_TOKEN"]
        require(bool(token.strip()), "Missing GitHub ref lookup token")
        require(bool(os.environ["COMMONS_REGISTRY_TOKEN"].strip()), "Missing GHCR token")
        with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"],
                                         prefix="commons-registry-") as temporary:
            registry = Registry(Path(temporary) / "auth.json")
            registry.login(os.environ["GITHUB_ACTOR"], os.environ["COMMONS_REGISTRY_TOKEN"])
            journal = Path(os.environ["RUNNER_TEMP"]) / f"commons-release-{run.run_id}-{run.run_attempt}.jsonl"
            with Path(os.environ["GITHUB_OUTPUT"]).open("a") as outputs:
                outputs.write(f"journal={journal}\n")
            payload = promote(candidates, run, registry, lambda: github_head(run, branch, token), journal)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as outputs:
        outputs.write(f"release={json.dumps(payload, separators=(',', ':'))}\n")


if __name__ == "__main__":
    try:
        main()
    except (ContractError, KeyError, OSError, ValueError, subprocess.TimeoutExpired,
            urllib.error.URLError) as error:
        raise SystemExit(f"Candidate validation or publication stopped: {error}") from None
