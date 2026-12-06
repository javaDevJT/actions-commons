#!/usr/bin/env python3
"""Write bounded, redacted Gitleaks JSON and SARIF reports for CI retention."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile


MAX_RAW_REPORT_BYTES = 8 * 1024 * 1024
MAX_FINDINGS = 500
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_RULE_ID_LENGTH = 128
MAX_PATH_LENGTH = 1024
_SHA = re.compile(r"^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
_RULE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


class ReportError(Exception):
    """Raised for malformed input or an unsafe output path."""


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ReportError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> None:
    raise ReportError("non-standard JSON number")


def _under_runner_temp(value: str) -> Path:
    temp_root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    path = Path(value)
    if not path.is_absolute():
        raise ReportError("report path must be absolute")
    resolved = path.resolve(strict=False)
    try:
        resolved.relative_to(temp_root)
    except ValueError as exc:
        raise ReportError("report path must be under RUNNER_TEMP") from exc
    return resolved


def _atomic_json(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(payload) > MAX_OUTPUT_BYTES:
        raise ReportError("sanitized report exceeds output limit")
    descriptor, temporary_name = tempfile.mkstemp(prefix=".report-", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(payload)
        os.replace(temporary, path)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        temporary.unlink(missing_ok=True)
        raise


def _safe_relative_path(value: object) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 4096 or "\x00" in value:
        return None
    normalized = value.replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        return None
    result = path.as_posix()
    if len(result) > MAX_PATH_LENGTH:
        result = result[-MAX_PATH_LENGTH:]
    return result


def _positive_line(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return min(value, 2_147_483_647)


def _sanitize_findings(raw: object) -> tuple[list[dict[str, object]], int, bool, bool]:
    if not isinstance(raw, list):
        return [], 0, False, False
    total = len(raw)
    sanitized: list[dict[str, object]] = []
    for finding in raw[:MAX_FINDINGS]:
        if not isinstance(finding, dict):
            return [], total, total > MAX_FINDINGS, False
        rule_id = finding.get("RuleID")
        path = _safe_relative_path(finding.get("File"))
        if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id) or path is None:
            return [], total, total > MAX_FINDINGS, False
        item: dict[str, object] = {"rule_id": rule_id, "file": path}
        start_line = _positive_line(finding.get("StartLine"))
        end_line = _positive_line(finding.get("EndLine"))
        if start_line is not None:
            item["start_line"] = start_line
            if end_line is not None and end_line >= start_line:
                item["end_line"] = end_line
        commit = finding.get("Commit")
        if isinstance(commit, str) and _SHA.fullmatch(commit):
            item["commit"] = commit.lower()
        sanitized.append(item)
    return sanitized, total, total > MAX_FINDINGS, True


def _sarif(findings: list[dict[str, object]], scan_status: str) -> dict[str, object]:
    rule_ids = sorted({str(item["rule_id"]) for item in findings})
    results: list[dict[str, object]] = []
    for finding in findings:
        physical: dict[str, object] = {
            "artifactLocation": {"uri": finding["file"]},
        }
        region: dict[str, int] = {}
        if "start_line" in finding:
            region["startLine"] = int(finding["start_line"])
        if "end_line" in finding:
            region["endLine"] = int(finding["end_line"])
        if region:
            physical["region"] = region
        result: dict[str, object] = {
            "ruleId": finding["rule_id"],
            "level": "error",
            "message": {"text": f"Potential secret detected ({finding['rule_id']})."},
            "locations": [{"physicalLocation": physical}],
        }
        if "commit" in finding:
            result["partialFingerprints"] = {"commit": finding["commit"]}
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Gitleaks",
                        "rules": [
                            {
                                "id": rule_id,
                                "shortDescription": {"text": "Potential secret detected"},
                            }
                            for rule_id in rule_ids
                        ],
                    }
                },
                "results": results,
                "properties": {"scanStatus": scan_status},
            }
        ],
    }


def prepare(
    raw_report_path: str,
    summary_path: str,
    sarif_path: str,
    source_sha: str,
    scanner_outcome: str,
) -> tuple[str, int]:
    if not _SHA.fullmatch(source_sha):
        raise ReportError("source SHA must be a full commit SHA")
    raw_path = _under_runner_temp(raw_report_path)
    summary_file = _under_runner_temp(summary_path)
    sarif_file = _under_runner_temp(sarif_path)
    if len({raw_path, summary_file, sarif_file}) != 3:
        raise ReportError("raw and sanitized report paths must be distinct")

    status = "scanner-error"
    findings: list[dict[str, object]] = []
    finding_count = 0
    truncated = False
    valid = False
    if scanner_outcome == "success":
        try:
            if not raw_path.is_file() or raw_path.stat().st_size > MAX_RAW_REPORT_BYTES:
                raise ReportError("raw report missing or too large")
            with raw_path.open("rb") as report:
                raw_bytes = report.read(MAX_RAW_REPORT_BYTES + 1)
            if len(raw_bytes) > MAX_RAW_REPORT_BYTES:
                raise ReportError("raw report missing or too large")
            parsed = json.loads(
                raw_bytes.decode("utf-8", errors="strict"),
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
            findings, finding_count, truncated, valid = _sanitize_findings(parsed)
            status = ("findings" if finding_count else "clean") if valid else "invalid-report"
        except (OSError, UnicodeError, json.JSONDecodeError, ReportError, RecursionError):
            status = "invalid-report"
            findings = []
            finding_count = 0
            truncated = False
            valid = False

    summary = {
        "version": 1,
        "source_sha": source_sha.lower(),
        "scan_status": status,
        "finding_count": finding_count,
        "reported_findings": len(findings),
        "truncated": truncated,
        "findings": findings,
    }
    _atomic_json(summary_file, summary)
    _atomic_json(sarif_file, _sarif(findings, status))

    output = os.environ.get("GITHUB_OUTPUT")
    if not output:
        raise ReportError("GITHUB_OUTPUT is unavailable")
    with open(output, "a", encoding="utf-8") as stream:
        stream.write(f"scan_status={status}\n")
        stream.write(f"finding_count={finding_count}\n")
        stream.write(f"summary_path={summary_file}\n")
        stream.write(f"sarif_path={sarif_file}\n")
    return status, finding_count


def main() -> int:
    try:
        prepare(
            os.environ.get("RAW_REPORT_PATH", ""),
            os.environ.get("SUMMARY_PATH", ""),
            os.environ.get("SARIF_PATH", ""),
            os.environ.get("SOURCE_SHA", ""),
            os.environ.get("SCANNER_OUTCOME", ""),
        )
    except (KeyError, OSError, ReportError) as exc:
        print(f"prepare-report: failed code={type(exc).__name__}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
