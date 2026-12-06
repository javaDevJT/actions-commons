from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import sys
import unittest


ACTION_PATH = Path(__file__).parents[2] / "actions" / "artifact-cleanup" / "cleanup.py"
SPEC = importlib.util.spec_from_file_location("artifact_cleanup", ACTION_PATH)
assert SPEC and SPEC.loader
cleanup = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = cleanup
SPEC.loader.exec_module(cleanup)


NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
RUN_ID = 123456
ATTEMPT = 2
REPOSITORY = "example/project"
REPOSITORY_ID = 77
HEAD_SHA = "a" * 40
ATTEMPT_STARTED_AT = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)


def iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def artifact(
    artifact_id: int,
    name: str,
    *,
    created_at: datetime | None = None,
    run_id: int = RUN_ID,
    repository_id: int = REPOSITORY_ID,
    head_sha: str = HEAD_SHA,
    head_repository_id: int = REPOSITORY_ID,
    expired: bool = False,
) -> dict[str, object]:
    created_at = created_at or NOW - timedelta(days=10)
    return {
        "id": artifact_id,
        "name": name,
        "expired": expired,
        "created_at": iso(created_at),
        "expires_at": iso(created_at + timedelta(days=30)),
        "workflow_run": {
            "id": run_id,
            "repository_id": repository_id,
            "head_repository_id": head_repository_id,
            "head_sha": head_sha,
        },
    }


def run(*, repository: str = REPOSITORY, run_attempt: int = ATTEMPT) -> dict[str, object]:
    owner, name = repository.split("/", 1)
    return {
        "id": RUN_ID,
        "status": "completed",
        "run_attempt": run_attempt,
        "repository": {"id": REPOSITORY_ID, "full_name": f"{owner}/{name}"},
        "head_repository": {"id": REPOSITORY_ID},
        "head_sha": HEAD_SHA,
        "created_at": iso(datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)),
    }


def attempt(*, run_attempt: int = ATTEMPT) -> dict[str, object]:
    return {
        "id": RUN_ID,
        "status": "completed",
        "run_attempt": run_attempt,
        "repository": {"id": REPOSITORY_ID, "full_name": REPOSITORY},
        "head_sha": HEAD_SHA,
        "run_started_at": iso(ATTEMPT_STARTED_AT),
    }


class FakeApi:
    def __init__(self, artifacts: list[object], *, run_data=None, attempt_data=None):
        self.artifacts = artifacts
        self.run_data = run_data or run()
        self.attempt_data = attempt_data or attempt()
        self.deleted: list[tuple[str, int]] = []
        self.scopes: list[tuple[str, int]] = []

    def get_workflow_run(self, repository: str, run_id: int):
        self.scopes.append((repository, run_id))
        return self.run_data

    def get_workflow_run_attempt(self, repository: str, run_id: int, attempt_number: int):
        self.scopes.append((repository, run_id))
        return self.attempt_data

    def list_workflow_run_artifacts(self, repository: str, run_id: int):
        self.scopes.append((repository, run_id))
        return self.artifacts

    def delete_artifact(self, repository: str, artifact_id: int):
        self.deleted.append((repository, artifact_id))
        return True


class Response:
    def __init__(self, payload: object):
        self.status = 200
        self.headers = {"Content-Length": str(len(json.dumps(payload).encode()))}
        self._body = json.dumps(payload).encode()
        self.closed = False

    def read(self, size: int = -1):
        return self._body[:size]

    def close(self):
        self.closed = True


class PagedOpener:
    def __init__(self, pages: list[object]):
        self.pages = pages
        self.urls: list[str] = []

    def open(self, request, timeout=30):
        self.urls.append(request.full_url)
        page = int(request.full_url.split("page=")[-1])
        return Response(self.pages[page - 1])


class CleanupContracts(unittest.TestCase):
    def janitor(self, api: FakeApi, logs: list[str] | None = None):
        return cleanup.Janitor(api, REPOSITORY, now=NOW, log=(logs if logs is not None else []).append)

    def test_default_observe_plans_only_old_temporary_diagnostics(self):
        artifacts = [
            artifact(1, "commons-temporary-diagnostic-v1-shellcheck"),
            artifact(2, "commons-temporary-diagnostic-v1-new", created_at=NOW - timedelta(days=2)),
            artifact(3, "candidate-image-42"),
            artifact(4, "receipt-build-42"),
            artifact(5, "security-high-critical-42"),
            artifact(6, "native-qualification-42"),
        ]
        api = FakeApi(artifacts)
        logs: list[str] = []

        result = self.janitor(api, logs).cleanup(
            target_run_id=RUN_ID,
            target_run_attempt=ATTEMPT,
            selection=cleanup.SELECTION,
            reason="manual retention review",
        )

        self.assertEqual(result, {"eligible": 1, "deleted": 0, "missing": 0})
        self.assertEqual(api.deleted, [])
        self.assertIn("would_delete artifact_id=1", logs)
        self.assertFalse(any("would_delete artifact_id=3" in line for line in logs))

    def test_delete_is_bound_to_exact_repository_run_and_attempt(self):
        api = FakeApi([artifact(8, "commons-temporary-diagnostic-v1-test")])
        result = self.janitor(api).cleanup(
            target_run_id=str(RUN_ID),
            target_run_attempt=str(ATTEMPT),
            mode="delete",
            selection=cleanup.SELECTION,
            reason="completed cleanup",
            minimum_age_days="7",
        )

        self.assertEqual(result, {"eligible": 1, "deleted": 1, "missing": 0})
        self.assertEqual(api.deleted, [(REPOSITORY, 8)])
        self.assertTrue(all(scope == (REPOSITORY, RUN_ID) for scope in api.scopes))

    def test_stale_run_attempt_fails_before_listing_or_deleting(self):
        api = FakeApi(
            [artifact(9, "commons-temporary-diagnostic-v1-old")],
            run_data=run(run_attempt=ATTEMPT + 1),
        )
        with self.assertRaisesRegex(cleanup.CleanupError, "different attempt"):
            self.janitor(api).cleanup(
                target_run_id=RUN_ID,
                target_run_attempt=ATTEMPT,
                mode="delete",
                selection=cleanup.SELECTION,
                reason="completed cleanup",
            )
        self.assertEqual(api.deleted, [])
        self.assertEqual(api.scopes, [(REPOSITORY, RUN_ID)])

    def test_selection_rejects_protected_names_even_inside_temp_prefix(self):
        protected = [
            "commons-temporary-diagnostic-v1-candidate-image",
            "commons-temporary-diagnostic-v1-receipt-check",
            "commons-temporary-diagnostic-v1-security-report",
            "commons-temporary-diagnostic-v1-native-qualification",
        ]
        for name in protected:
            with self.subTest(name=name):
                self.assertTrue(cleanup._is_protected_name(name))
                self.assertFalse(cleanup._selection_matches(name, cleanup.SELECTION))

    def test_wrong_run_repository_commit_and_attempt_time_are_never_selected(self):
        api = FakeApi(
            [
                artifact(1, "commons-temporary-diagnostic-v1-wrong-run", run_id=RUN_ID + 1),
                artifact(2, "commons-temporary-diagnostic-v1-wrong-repo", repository_id=999),
                artifact(3, "commons-temporary-diagnostic-v1-wrong-sha", head_sha="b" * 40),
                artifact(
                    4,
                    "commons-temporary-diagnostic-v1-previous-attempt",
                    created_at=ATTEMPT_STARTED_AT - timedelta(minutes=1),
                ),
                artifact(5, "commons-temporary-diagnostic-v1-expired", expired=True),
            ]
        )
        result = self.janitor(api).cleanup(
            target_run_id=RUN_ID,
            target_run_attempt=ATTEMPT,
            selection=cleanup.SELECTION,
            reason="scope validation",
        )
        self.assertEqual(result["eligible"], 0)

    def test_more_than_delete_limit_fails_before_any_deletion(self):
        api = FakeApi(
            [artifact(i, f"commons-temporary-diagnostic-v1-item-{i}") for i in range(1, 27)]
        )
        with self.assertRaisesRegex(cleanup.CleanupError, "per-run delete limit"):
            self.janitor(api).cleanup(
                target_run_id=RUN_ID,
                target_run_attempt=ATTEMPT,
                mode="delete",
                selection=cleanup.SELECTION,
                reason="bounded batch",
            )
        self.assertEqual(api.deleted, [])

    def test_fixed_profile_and_reason_are_required(self):
        api = FakeApi([])
        janitor = self.janitor(api)
        with self.assertRaisesRegex(cleanup.CleanupError, "selection must be"):
            janitor.cleanup(
                target_run_id=RUN_ID,
                target_run_attempt=ATTEMPT,
                selection="any-name-prefix",
                reason="valid reason",
            )
        with self.assertRaisesRegex(cleanup.CleanupError, "reason"):
            janitor.cleanup(
                target_run_id=RUN_ID,
                target_run_attempt=ATTEMPT,
                selection=cleanup.SELECTION,
                reason="bad\nreason",
            )
        self.assertEqual(api.scopes, [])

    def test_artifact_pagination_is_bounded_and_uses_exact_run_endpoint(self):
        first_page = {"total_count": 101, "artifacts": [{"id": i} for i in range(100)]}
        second_page = {"total_count": 101, "artifacts": [{"id": 101}]}
        opener = PagedOpener([first_page, second_page])
        api = cleanup.GitHubApi("safe-test-token", opener=opener)

        result = api.list_workflow_run_artifacts(REPOSITORY, RUN_ID)

        self.assertEqual(len(result), 101)
        self.assertEqual(len(opener.urls), 2)
        self.assertTrue(all(f"/repos/{REPOSITORY}/actions/runs/{RUN_ID}/artifacts?" in url for url in opener.urls))

    def test_artifact_pagination_refuses_unbounded_counts(self):
        opener = PagedOpener([{"total_count": cleanup.MAX_ARTIFACTS + 1, "artifacts": []}])
        api = cleanup.GitHubApi("safe-test-token", opener=opener)
        with self.assertRaisesRegex(cleanup.CleanupError, "artifact-count limit"):
            api.list_workflow_run_artifacts(REPOSITORY, RUN_ID)
        self.assertEqual(len(opener.urls), 1)


if __name__ == "__main__":
    unittest.main()
