#!/usr/bin/env python3
"""Bounded Actions artifact janitor for one caller repository, run, and attempt."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


API_ROOT = "https://api.github.com"
API_VERSION = "2022-11-28"
PAGE_SIZE = 100
MAX_ARTIFACTS = 1000
MAX_DELETES = 25
MAX_JSON_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_REASON_LENGTH = 160
SELECTION = "temporary-diagnostics-v1"
_REPO_PART = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_DECIMAL_ID = re.compile(r"^[1-9][0-9]{0,19}$")
_SHA = re.compile(r"^(?:[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")
_TEMP_DIAGNOSTIC = re.compile(
    r"^commons-temporary-diagnostic-v1-[a-z0-9](?:[a-z0-9._-]{0,79})$"
)
_SAFE_REASON = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.,:;()/\-]{2,159}$")
_PROTECTED_PREFIXES = (
    "candidate-",
    "verified-candidate-",
    "oci-candidate-",
    "receipt-",
    "quarterback-receipt-",
    "security-",
    "source-security-",
    "security-high-critical-",
    "gitleaks-",
    "sarif-",
    "native-",
    "native-qualification-",
    "runner-qualification-",
    "attestation-",
    "provenance-",
)
_PROTECTED_COMPONENTS = {
    "attestation",
    "candidate",
    "native",
    "provenance",
    "qualification",
    "receipt",
    "sarif",
    "scan",
    "security",
    "source",
}


class CleanupError(Exception):
    """Raised when input, API data, or scope validation fails."""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_repository(value: str) -> str:
    if not isinstance(value, str) or value.count("/") != 1:
        raise CleanupError("GITHUB_REPOSITORY must be owner/name")
    owner, name = value.split("/", 1)
    if (
        owner in (".", "..")
        or name in (".", "..")
        or not _REPO_PART.fullmatch(owner)
        or not _REPO_PART.fullmatch(name)
    ):
        raise CleanupError("GITHUB_REPOSITORY contains invalid characters")
    return f"{owner}/{name}"


def validate_run_id(value: object, field: str = "run ID") -> int:
    text = str(value)
    if not _DECIMAL_ID.fullmatch(text):
        raise CleanupError(f"{field} must be a positive decimal integer")
    parsed = int(text)
    if parsed > 9_223_372_036_854_775_807:
        raise CleanupError(f"{field} is outside the supported range")
    return parsed


def validate_minimum_age(value: object) -> int:
    if isinstance(value, bool):
        raise CleanupError("minimum age must be an integer from 1 through 90")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise CleanupError("minimum age must be an integer from 1 through 90") from exc
    if str(parsed) != str(value) or not 1 <= parsed <= 90:
        raise CleanupError("minimum age must be an integer from 1 through 90")
    return parsed


def validate_reason(value: object) -> str:
    if not isinstance(value, str) or len(value) > MAX_REASON_LENGTH or not _SAFE_REASON.fullmatch(value):
        raise CleanupError("reason must be 3 to 160 safe printable characters")
    return value


def parse_timestamp(value: object) -> datetime:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise CleanupError("timestamp is missing or malformed")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CleanupError("timestamp is missing or malformed") from exc
    if parsed.tzinfo is None:
        raise CleanupError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def _strict_json(raw: bytes) -> object:
    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise CleanupError("GitHub API JSON contains duplicate keys")
            result[key] = value
        return result

    def reject_constant(_value: str) -> None:
        raise CleanupError("GitHub API JSON contains a non-standard number")

    try:
        return json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise CleanupError("GitHub API returned malformed JSON") from exc


def _run_identity(
    run: object,
    repository: str,
    run_id: int,
    attempt_number: int,
) -> dict[str, object]:
    if not isinstance(run, dict) or not _is_int(run.get("id")) or run["id"] != run_id:
        raise CleanupError("workflow run ID did not match the selected run")
    if run.get("status") != "completed":
        raise CleanupError("workflow run is not completed")
    if not _is_int(run.get("run_attempt")) or run["run_attempt"] != attempt_number:
        raise CleanupError("workflow run has moved to a different attempt")
    repository_object = run.get("repository")
    if (
        not isinstance(repository_object, dict)
        or not isinstance(repository_object.get("full_name"), str)
        or repository_object["full_name"].casefold() != repository.casefold()
        or not _is_int(repository_object.get("id"))
        or repository_object["id"] < 1
    ):
        raise CleanupError("workflow run repository did not match GITHUB_REPOSITORY")
    head_sha = run.get("head_sha")
    if not isinstance(head_sha, str) or not _SHA.fullmatch(head_sha):
        raise CleanupError("workflow run source revision is missing or invalid")
    head_repository = run.get("head_repository")
    head_repository_id: int | None = None
    if head_repository is not None:
        if not isinstance(head_repository, dict) or not _is_int(head_repository.get("id")):
            raise CleanupError("workflow run head repository is malformed")
        head_repository_id = head_repository["id"]
    return {
        "id": run_id,
        "repository_id": repository_object["id"],
        "head_repository_id": head_repository_id,
        "head_sha": head_sha.lower(),
        "created_at": parse_timestamp(run.get("created_at")),
    }


def _attempt_started_at(
    attempt: object,
    repository: str,
    run_id: int,
    attempt_number: int,
    identity: dict[str, object],
) -> datetime:
    if not isinstance(attempt, dict) or not _is_int(attempt.get("id")) or attempt["id"] != run_id:
        raise CleanupError("workflow attempt did not match the selected run")
    if attempt.get("status") != "completed":
        raise CleanupError("workflow attempt is not completed")
    if not _is_int(attempt.get("run_attempt")) or attempt["run_attempt"] != attempt_number:
        raise CleanupError("workflow attempt number did not match the selection")
    repository_object = attempt.get("repository")
    attempt_sha = attempt.get("head_sha")
    if (
        not isinstance(repository_object, dict)
        or not isinstance(repository_object.get("full_name"), str)
        or repository_object["full_name"].casefold() != repository.casefold()
        or not _is_int(repository_object.get("id"))
        or repository_object["id"] != identity["repository_id"]
    ):
        raise CleanupError("workflow attempt repository did not match the caller")
    if not isinstance(attempt_sha, str) or attempt_sha.casefold() != identity["head_sha"]:
        raise CleanupError("workflow attempt source revision did not match the run")
    return parse_timestamp(attempt.get("run_started_at"))


def _is_protected_name(name: str) -> bool:
    lowered = name.casefold()
    if lowered.startswith(_PROTECTED_PREFIXES):
        return True
    if lowered.startswith("commons-temporary-diagnostic-v1-"):
        suffix = lowered.removeprefix("commons-temporary-diagnostic-v1-")
        components = {part for part in re.split(r"[._-]+", suffix) if part}
        return bool(components & _PROTECTED_COMPONENTS)
    return False


def _selection_matches(name: object, selection: str) -> bool:
    if selection != SELECTION or not isinstance(name, str):
        return False
    if _is_protected_name(name):
        return False
    return _TEMP_DIAGNOSTIC.fullmatch(name) is not None


def _artifact_matches_attempt(
    artifact: dict[str, object],
    repository_id: int,
    head_repository_id: int | None,
    head_sha: str,
    run_id: int,
) -> bool:
    workflow_run = artifact.get("workflow_run")
    if not isinstance(workflow_run, dict):
        return False
    if not _is_int(workflow_run.get("id")) or workflow_run["id"] != run_id:
        return False
    if not _is_int(workflow_run.get("repository_id")) or workflow_run["repository_id"] != repository_id:
        return False
    artifact_sha = workflow_run.get("head_sha")
    if not isinstance(artifact_sha, str) or artifact_sha.casefold() != head_sha:
        return False
    if head_repository_id is not None:
        linked_head_repository_id = workflow_run.get("head_repository_id")
        if not _is_int(linked_head_repository_id) or linked_head_repository_id != head_repository_id:
            return False
    return True


def _is_old_selected_artifact(
    artifact: object,
    *,
    selection: str,
    repository_id: int,
    head_repository_id: int | None,
    head_sha: str,
    run_id: int,
    run_created_at: datetime,
    attempt_started_at: datetime,
    now: datetime,
    minimum_age: timedelta,
) -> int | None:
    if not isinstance(artifact, dict):
        raise CleanupError("workflow artifact listing contains a malformed item")
    name = artifact.get("name")
    if not _selection_matches(name, selection):
        return None
    artifact_id = artifact.get("id")
    if not _is_int(artifact_id) or artifact_id < 1:
        raise CleanupError("selected artifact has an invalid ID")
    if artifact.get("expired") is not False:
        return None
    if not _artifact_matches_attempt(
        artifact, repository_id, head_repository_id, head_sha, run_id
    ):
        return None
    try:
        created_at = parse_timestamp(artifact.get("created_at"))
        expires_at = parse_timestamp(artifact.get("expires_at"))
    except CleanupError:
        return None
    if created_at < run_created_at or created_at < attempt_started_at:
        return None
    if created_at > now or expires_at <= created_at or expires_at <= now:
        return None
    if now - created_at < minimum_age:
        return None
    return artifact_id


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHubApi:
    """Small REST client that constructs every endpoint from validated caller scope."""

    def __init__(self, token: str, opener=None):
        if not isinstance(token, str) or not token or len(token) > 4096 or any(c.isspace() for c in token):
            raise CleanupError("GitHub token is missing or malformed")
        self._token = token
        self._opener = opener or urllib.request.build_opener(_NoRedirect())

    def _request(self, method: str, path: str, query: dict[str, int] | None = None) -> object:
        if not path.startswith("/repos/") or ".." in path.split("/"):
            raise CleanupError("refusing a GitHub API path outside repository scope")
        url = API_ROOT + path
        if query is not None:
            url += "?" + urllib.parse.urlencode(query)
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "User-Agent": "actions-commons-artifact-cleanup",
            "X-GitHub-Api-Version": API_VERSION,
        }
        request = urllib.request.Request(url, headers=headers, method=method)
        try:
            response = self._opener.open(request, timeout=30)
        except urllib.error.HTTPError as exc:
            response = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CleanupError("GitHub API request failed") from exc
        try:
            status = getattr(response, "status", getattr(response, "code", 0))
            if method == "DELETE" and status == 404:
                return False
            if method == "DELETE" and status == 204:
                return True
            if not 200 <= status < 300:
                raise CleanupError(f"GitHub API returned HTTP {status}")
            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                try:
                    if int(content_length) > MAX_JSON_RESPONSE_BYTES:
                        raise CleanupError("GitHub API response exceeds the size limit")
                except ValueError as exc:
                    raise CleanupError("GitHub API response size is malformed") from exc
            raw = response.read(MAX_JSON_RESPONSE_BYTES + 1)
            if len(raw) > MAX_JSON_RESPONSE_BYTES:
                raise CleanupError("GitHub API response exceeds the size limit")
            if method == "DELETE":
                raise CleanupError("GitHub API returned an unexpected delete response")
            return _strict_json(raw)
        finally:
            response.close()

    @staticmethod
    def _repo_path(repository: str) -> str:
        owner, name = repository.split("/", 1)
        return f"/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(name, safe='')}"

    def get_workflow_run(self, repository: str, run_id: int) -> object:
        return self._request("GET", f"{self._repo_path(repository)}/actions/runs/{run_id}")

    def get_workflow_run_attempt(self, repository: str, run_id: int, attempt_number: int) -> object:
        return self._request(
            "GET",
            f"{self._repo_path(repository)}/actions/runs/{run_id}/attempts/{attempt_number}",
        )

    def list_workflow_run_artifacts(self, repository: str, run_id: int) -> list[object]:
        artifacts: list[object] = []
        page = 1
        expected_total: int | None = None
        while True:
            response = self._request(
                "GET",
                f"{self._repo_path(repository)}/actions/runs/{run_id}/artifacts",
                {"per_page": PAGE_SIZE, "page": page},
            )
            if not isinstance(response, dict) or not isinstance(response.get("artifacts"), list):
                raise CleanupError("GitHub artifact-list response is malformed")
            total = response.get("total_count")
            batch = response["artifacts"]
            if not _is_int(total) or total < 0:
                raise CleanupError("GitHub artifact-list total_count is invalid")
            if expected_total is None:
                expected_total = total
                if expected_total > MAX_ARTIFACTS:
                    raise CleanupError("workflow run exceeds the artifact-count limit")
            elif total != expected_total:
                raise CleanupError("workflow artifact count changed during pagination")
            if len(batch) > PAGE_SIZE or len(artifacts) + len(batch) > MAX_ARTIFACTS:
                raise CleanupError("workflow run exceeds the artifact-count limit")
            artifacts.extend(batch)
            if len(artifacts) == expected_total:
                break
            if not batch:
                raise CleanupError("workflow artifact pagination ended early")
            page += 1
        return artifacts

    def delete_artifact(self, repository: str, artifact_id: int) -> bool:
        return bool(
            self._request(
                "DELETE",
                f"{self._repo_path(repository)}/actions/artifacts/{artifact_id}",
            )
        )


class Janitor:
    def __init__(self, api, repository: str, now: datetime | None = None, log=None):
        self.api = api
        self.repository = validate_repository(repository)
        self.now = now or datetime.now(timezone.utc)
        if self.now.tzinfo is None:
            raise CleanupError("cleanup clock must include a timezone")
        self.now = self.now.astimezone(timezone.utc)
        self.log = log or (lambda _message: None)

    def _read_scope(self, run_id: int, attempt_number: int) -> tuple[dict[str, object], datetime]:
        run = self.api.get_workflow_run(self.repository, run_id)
        identity = _run_identity(run, self.repository, run_id, attempt_number)
        attempt = self.api.get_workflow_run_attempt(self.repository, run_id, attempt_number)
        attempt_started_at = _attempt_started_at(
            attempt, self.repository, run_id, attempt_number, identity
        )
        return identity, attempt_started_at

    def cleanup(
        self,
        *,
        target_run_id: object,
        target_run_attempt: object,
        mode: str = "observe",
        selection: str = SELECTION,
        reason: str,
        minimum_age_days: object = 7,
    ) -> dict[str, int | str]:
        run_id = validate_run_id(target_run_id)
        attempt_number = validate_run_id(target_run_attempt, "run attempt")
        if mode not in ("observe", "delete"):
            raise CleanupError("mode must be observe or delete")
        if selection != SELECTION:
            raise CleanupError(f"selection must be {SELECTION}")
        reason = validate_reason(reason)
        age_days = validate_minimum_age(minimum_age_days)
        minimum_age = timedelta(days=age_days)

        identity, attempt_started_at = self._read_scope(run_id, attempt_number)
        artifacts = self.api.list_workflow_run_artifacts(self.repository, run_id)
        eligible: list[int] = []
        for artifact in artifacts:
            artifact_id = _is_old_selected_artifact(
                artifact,
                selection=selection,
                repository_id=int(identity["repository_id"]),
                head_repository_id=identity["head_repository_id"],
                head_sha=str(identity["head_sha"]),
                run_id=run_id,
                run_created_at=identity["created_at"],
                attempt_started_at=attempt_started_at,
                now=self.now,
                minimum_age=minimum_age,
            )
            if artifact_id is not None:
                eligible.append(artifact_id)
        if len(set(eligible)) != len(eligible):
            raise CleanupError("workflow artifact listing contains duplicate selected IDs")
        if len(eligible) > MAX_DELETES:
            raise CleanupError("eligible artifacts exceed the per-run delete limit")

        self.log(
            "plan"
            f" mode={mode} repo={self.repository} run_id={run_id} attempt={attempt_number}"
            f" selection={selection} minimum_age_days={age_days}"
            f" reason={reason} eligible={len(eligible)}"
        )
        if mode == "observe":
            for artifact_id in eligible:
                self.log(f"would_delete artifact_id={artifact_id}")
            return {"eligible": len(eligible), "deleted": 0, "missing": 0}

        deleted = missing = 0
        for artifact_id in eligible:
            current_run = self.api.get_workflow_run(self.repository, run_id)
            current_identity = _run_identity(
                current_run, self.repository, run_id, attempt_number
            )
            if current_identity != identity:
                raise CleanupError("workflow run scope changed during cleanup")
            current_attempt = self.api.get_workflow_run_attempt(
                self.repository, run_id, attempt_number
            )
            if _attempt_started_at(
                current_attempt, self.repository, run_id, attempt_number, current_identity
            ) != attempt_started_at:
                raise CleanupError("workflow attempt changed during cleanup")
            try:
                removed = self.api.delete_artifact(self.repository, artifact_id)
            except CleanupError as exc:
                raise CleanupError(
                    f"artifact deletion failed after {deleted} deletes"
                ) from exc
            if removed:
                deleted += 1
                self.log(f"deleted artifact_id={artifact_id}")
            else:
                missing += 1
                self.log(f"already_absent artifact_id={artifact_id}")
        self.log(f"summary run_id={run_id} attempt={attempt_number} deleted={deleted} missing={missing}")
        return {"eligible": len(eligible), "deleted": deleted, "missing": missing}


def main() -> int:
    try:
        repository = validate_repository(os.environ.get("GITHUB_REPOSITORY", ""))
        token = os.environ.get("GH_TOKEN", "")
        janitor = Janitor(
            GitHubApi(token),
            repository,
            log=lambda message: print(f"artifact-cleanup: {message}", file=sys.stderr),
        )
        janitor.cleanup(
            target_run_id=os.environ.get("TARGET_RUN_ID", ""),
            target_run_attempt=os.environ.get("TARGET_RUN_ATTEMPT", ""),
            mode=os.environ.get("CLEANUP_MODE", "observe"),
            selection=os.environ.get("CLEANUP_SELECTION", ""),
            reason=os.environ.get("CLEANUP_REASON", ""),
            minimum_age_days=os.environ.get("MINIMUM_AGE_DAYS", "7"),
        )
    except CleanupError as exc:
        print(f"artifact-cleanup: failed reason={exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
