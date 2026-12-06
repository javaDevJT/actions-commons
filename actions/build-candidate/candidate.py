#!/usr/bin/env python3
"""Validate candidate build inputs and write post-scan evidence."""

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys


def fail(message: str) -> None:
    print(f"::error::{message}", file=sys.stderr)
    raise SystemExit(1)


def output(values: dict[str, str]) -> None:
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        for key, value in values.items():
            if "\n" in value or "\r" in value:
                fail(f"output {key} cannot contain a newline")
            stream.write(f"{key}={value}\n")


def is_within(path: pathlib.Path, root: pathlib.Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def platforms_from_env() -> list[str]:
    platforms = os.environ["PLATFORMS"].split(",")
    if not platforms or any(not platform for platform in platforms):
        fail("platforms must be a non-empty comma-separated list")
    if len(platforms) > 8:
        fail("platforms must contain no more than eight entries")
    if len(set(platforms)) != len(platforms):
        fail("platforms must be ordered and unique")
    for platform in platforms:
        if not re.fullmatch(r"linux/[a-z0-9]+(?:/v[1-9][0-9]*)?", platform):
            fail(f"unsupported platform syntax: {platform}")
    return platforms


def valid_metadata() -> tuple[pathlib.Path, list[str], str, str, str]:
    source_root = pathlib.Path(os.environ["SOURCE_ROOT"]).resolve(strict=True)
    source_sha = os.environ["SOURCE_SHA"]
    caller_sha = os.environ["CALLER_SHA"]
    if not re.fullmatch(r"[0-9a-f]{40}", source_sha):
        fail("source_sha must be a lowercase 40-character commit SHA")
    if source_sha != caller_sha:
        fail("source_sha must match the exact caller github.sha")
    head = subprocess.check_output(
        ["git", "-C", str(source_root), "rev-parse", "HEAD"], text=True
    ).strip()
    if head != source_sha:
        fail(f"checked-out source {head} does not match source_sha")

    repository = os.environ["REPOSITORY"].lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*", repository):
        fail("repository must be an owner/name pair")
    repository_id = os.environ["REPOSITORY_ID"]
    if not re.fullmatch(r"[1-9][0-9]*", repository_id):
        fail("repository_id must be a positive numeric string")
    for name in ("RUN_ID", "RUN_ATTEMPT"):
        if not re.fullmatch(r"[1-9][0-9]*", os.environ[name]):
            fail(f"{name.lower()} must be a positive numeric string")
    component = os.environ["COMPONENT"]
    if len(component) > 64 or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", component):
        fail("component must be a lowercase slug of letters, digits, and single hyphens")
    image = os.environ["IMAGE"]
    image_pattern = r"ghcr\.io/[a-z0-9-]+/[a-z0-9]+(?:[._-]+[a-z0-9]+)*"
    if not re.fullmatch(image_pattern, image):
        fail("image must be a canonical lowercase ghcr.io/owner/package path without tag or digest")
    owner = repository.split("/", 1)[0]
    if image.split("/", 2)[1] != owner:
        fail("GHCR image owner must match the caller repository owner")
    commons_sha = os.environ["COMMONS_SHA"]
    if not re.fullmatch(r"[0-9a-f]{40}", commons_sha):
        fail("commons_sha must be a lowercase 40-character commit SHA")
    transport = os.environ["TRANSPORT"]
    if transport not in {"oci-archive", "registry"}:
        fail("transport must be oci-archive or registry")
    return source_root, platforms_from_env(), repository, image, transport


def resolve_inside(
    root: pathlib.Path, raw: str, label: str, want_directory: bool
) -> pathlib.Path:
    candidate = pathlib.Path(raw)
    if candidate.is_absolute():
        fail(f"{label} must be relative to the caller checkout")
    try:
        resolved = (root / candidate).resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError):
        fail(f"{label} must exist inside the caller checkout")
    if want_directory and not resolved.is_dir():
        fail(f"{label} must be a directory")
    if not want_directory and not resolved.is_file():
        fail(f"{label} must be a regular file")
    return resolved


def prepare() -> None:
    source_root, platforms, _, image, transport = valid_metadata()
    context = resolve_inside(source_root, os.environ["CONTEXT"], "context", True)
    dockerfile = resolve_inside(source_root, os.environ["DOCKERFILE"], "dockerfile", False)
    if not is_within(dockerfile, context):
        fail("dockerfile must be inside the selected build context")

    run_id = os.environ["RUN_ID"]
    run_attempt = os.environ["RUN_ATTEMPT"]
    component = os.environ["COMPONENT"]
    runner_temp = pathlib.Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    candidate_directory = runner_temp / f"candidate-{run_id}-{run_attempt}-{component}"
    if candidate_directory.exists() or candidate_directory.is_symlink():
        if candidate_directory.is_symlink():
            fail("candidate output directory is unsafe")
        existing = candidate_directory.resolve(strict=True)
        if not is_within(existing, runner_temp):
            fail("candidate output directory is unsafe")
        shutil.rmtree(existing)
    candidate_directory.mkdir(mode=0o700)
    archive = candidate_directory / "candidate.tar"
    report = candidate_directory / "grype.json"
    artifact_name = f"candidate-{run_id}-{run_attempt}-{component}"
    staging_tag = artifact_name
    if transport == "registry" and not re.fullmatch(r"[a-z0-9-]{1,128}", staging_tag):
        fail("staging tag is not a valid lowercase Docker tag")

    output(
        {
            "context": str(context),
            "dockerfile": str(dockerfile),
            "platforms": ",".join(platforms),
            "platforms_json": json.dumps(platforms, separators=(",", ":")),
            "image": image,
            "component": component,
            "candidate_directory": str(candidate_directory),
            "archive": str(archive),
            "report": str(report),
            "artifact_name": artifact_name,
            "staging_tag": staging_tag,
        }
    )


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record() -> None:
    _, platforms, repository, image, transport = valid_metadata()
    candidate_raw = pathlib.Path(os.environ["CANDIDATE_DIRECTORY"])
    if candidate_raw.is_symlink():
        fail("candidate_directory must not be a symbolic link")
    candidate_directory = candidate_raw.resolve(strict=True)
    runner_temp = pathlib.Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if not is_within(candidate_directory, runner_temp):
        fail("candidate_directory must be inside RUNNER_TEMP")

    report_raw = pathlib.Path(os.environ["GRYPE_REPORT"])
    if report_raw.is_symlink():
        fail("grype_report must not be a symbolic link")
    report = report_raw.resolve(strict=True)
    expected_report = candidate_directory / "grype.json"
    if report != expected_report or not report.is_file():
        fail("grype_report must be candidate_directory/grype.json")
    try:
        grype = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        fail("grype report must be valid JSON")
    if not isinstance(grype, dict) or grype.get("schema_version") != 1:
        fail("grype report must use the platform report envelope schema_version 1")
    reports = grype.get("reports")
    if not isinstance(reports, dict) or list(reports.keys()) != platforms:
        fail("grype report platform keys must exactly match the ordered declared platforms")
    if any(not isinstance(value, dict) for value in reports.values()):
        fail("Grype must produce a native JSON report for every declared platform")

    evidence: dict[str, object] = {
        "schema_version": 1,
        "repository": repository,
        "repository_id": os.environ["REPOSITORY_ID"],
        "source_sha": os.environ["SOURCE_SHA"],
        "run_id": os.environ["RUN_ID"],
        "run_attempt": os.environ["RUN_ATTEMPT"],
        "component": os.environ["COMPONENT"],
        "transport": transport,
        "image": image,
        "platforms": platforms,
        "scans": [
            {
                "id": "grype",
                "status": "passed",
                "report_file": "grype.json",
                "report_sha256": sha256_file(report),
            }
        ],
        "commons_sha": os.environ["COMMONS_SHA"],
    }

    if transport == "oci-archive":
        archive_raw = pathlib.Path(os.environ["ARCHIVE"])
        if archive_raw.is_symlink():
            fail("archive must not be a symbolic link")
        archive = archive_raw.resolve(strict=True)
        expected_archive = candidate_directory / "candidate.tar"
        if archive != expected_archive or not archive.is_file():
            fail("archive must be candidate_directory/candidate.tar")
        evidence["archive_sha256"] = sha256_file(archive)
    else:
        digest = os.environ["DIGEST"]
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
            fail("registry transport requires an immutable sha256 digest")
        evidence["digest"] = digest

    evidence_path = candidate_directory / "evidence.json"
    temporary = candidate_directory / "evidence.json.tmp"
    serialized = json.dumps(evidence, indent=2, separators=(",", ": ")) + "\n"
    temporary.write_text(serialized, encoding="utf-8")
    temporary.replace(evidence_path)
    output(
        {
            "evidence_json": json.dumps(evidence, separators=(",", ":"), ensure_ascii=False),
            "evidence_sha256": sha256_file(evidence_path),
            "archive_sha256": str(evidence.get("archive_sha256", "")),
            "digest": str(evidence.get("digest", "")),
        }
    )


def main() -> None:
    phase = os.environ["PHASE"]
    if phase == "prepare":
        prepare()
    elif phase == "record":
        record()
    else:
        fail("phase must be prepare or record")


if __name__ == "__main__":
    main()
