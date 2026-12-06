#!/usr/bin/env bash
set -euo pipefail
umask 077

scanner=${1:?Gitleaks executable is required}
source_path=${2:?Caller source checkout is required}
report_path=${3:?Gitleaks report path is required}
policy_profile=${4:?Gitleaks policy profile is required}
findings_gate=${5:?Gitleaks findings gate is required}

fail() {
  printf '::error::%s\n' "$1" >&2
  exit 1
}

case "$policy_profile" in
  all-history|gitleaks-default|event-range|website-snapshot) ;;
  *) fail 'Unsupported Gitleaks policy profile.' ;;
esac
case "$findings_gate" in
  report|step) ;;
  *) fail 'Unsupported Gitleaks findings gate.' ;;
esac

case "$source_path" in
  /*) source_dir="$source_path" ;;
  *) source_dir="$GITHUB_WORKSPACE/$source_path" ;;
esac
[[ -d "$source_dir" ]] || fail 'Gitleaks source directory is missing.'
source_dir=$(cd -- "$source_dir" && pwd -P)
git -C "$source_dir" rev-parse --is-inside-work-tree >/dev/null ||
  fail 'Gitleaks source directory is not a Git checkout.'

temp_root=$(cd -- "$RUNNER_TEMP" && pwd -P)
case "$report_path" in
  "$RUNNER_TEMP"/*) ;;
  *) fail 'Gitleaks report must be written under RUNNER_TEMP.' ;;
esac
report_relative=${report_path#"$RUNNER_TEMP"/}
[[ -n "$report_relative" && "$report_relative" != "$report_path" ]] ||
  fail 'Invalid Gitleaks report path.'
case "/$report_relative/" in
  */../*|*/./*) fail 'Gitleaks report path must not traverse directories.' ;;
esac
report_leaf=${report_relative##*/}
[[ "$report_leaf" != . && "$report_leaf" != .. ]] || fail 'Invalid Gitleaks report path.'
report_dir="$RUNNER_TEMP"
report_parent=${report_relative%/*}
if [[ "$report_parent" != "$report_relative" ]]; then
  IFS='/' read -r -a report_components <<< "$report_parent"
  for component in "${report_components[@]}"; do
    [[ -n "$component" && "$component" != . && "$component" != .. ]] ||
      fail 'Invalid Gitleaks report path.'
    next_dir="$report_dir/$component"
    [[ ! -L "$next_dir" ]] || fail 'Gitleaks report path must not use symlinks.'
    mkdir -p -- "$next_dir"
    [[ -d "$next_dir" && ! -L "$next_dir" ]] || fail 'Gitleaks report path must use directories.'
    report_dir="$next_dir"
  done
fi
report_dir=$(cd -- "$report_dir" && pwd -P)
case "$report_dir/" in
  "$temp_root/"|"$temp_root"/*/) ;;
  *) fail 'Gitleaks report must be written under RUNNER_TEMP.' ;;
esac
report_path="$report_dir/$report_leaf"
[[ ! -L "$report_dir" && ! -L "$report_path" ]] || fail 'Gitleaks report path must not use symlinks.'
: > "$report_path"
printf 'report_path=%s\n' "$report_path" >> "$GITHUB_OUTPUT"

scan_dir=$(mktemp -d "$RUNNER_TEMP/gitleaks-policy.XXXXXXXX")
trap 'rm -rf -- "$scan_dir"' EXIT
head=$(git -C "$source_dir" rev-parse --verify HEAD) || fail 'Gitleaks source checkout has no commit.'
sha_pattern='^[0-9a-f]{40}$'
zero_sha=0000000000000000000000000000000000000000

common_flags=(
  --redact=100
  --no-banner
  --no-color
  --report-format=json
  --report-path="$report_path"
)
if [[ "$findings_gate" == report ]]; then
  # The Commons source workflow sanitizes the report and applies the final finding gate.
  common_flags+=(--exit-code=0)
else
  # Match the native Gitleaks default so legacy direct scan steps fail on findings.
  common_flags+=(--exit-code=1)
fi

report_findings() {
  python3 - "$report_path" <<'PY'
import json
from pathlib import Path
import re
import sys

try:
    report = Path(sys.argv[1])
    if report.stat().st_size > 8 * 1024 * 1024:
        raise SystemExit(2)
    findings = json.loads(report.read_text(encoding="utf-8"))
except (OSError, UnicodeError, json.JSONDecodeError):
    raise SystemExit(2)
if not isinstance(findings, list):
    raise SystemExit(2)
if not findings:
    raise SystemExit(1)

print(f"Gitleaks findings detected count={len(findings)}")
for finding in findings[:50]:
    if not isinstance(finding, dict):
        print("Gitleaks finding details unavailable")
        continue
    rule = finding.get("RuleID")
    if not isinstance(rule, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", rule):
        rule = "unknown"
    path = finding.get("File")
    if not isinstance(path, str):
        path = "unknown"
    path = path.replace("\\", "/")
    if path.startswith("/") or any(part in ("", ".", "..") for part in path.split("/")):
        path = "unknown"
    path = re.sub(r"[^A-Za-z0-9._/-]", "_", path)[:180] or "unknown"
    line = finding.get("StartLine")
    if isinstance(line, bool) or not isinstance(line, int) or line < 1:
        line = "?"
    print(f"Gitleaks finding rule={rule} file={path} line={line}")
if len(findings) > 50:
    print(f"Gitleaks finding details omitted={len(findings) - 50}")
PY
}

run_gitleaks() {
  local scan_status=0
  "$@" || scan_status=$?
  if [[ "$findings_gate" == step ]]; then
    if [[ "$scan_status" -ne 0 ]]; then
      report_findings || true
      return "$scan_status"
    fi
    local report_status=0
    report_findings || report_status=$?
    case "$report_status" in
      0) return 1 ;;
      1) return 0 ;;
      *) fail 'Gitleaks did not produce a valid findings report.' ;;
    esac
  fi
  return "$scan_status"
}

case "$policy_profile" in
  all-history)
    # This is the original Commons policy: scan every ref in the full caller checkout.
    run_gitleaks "$scanner" git "${common_flags[@]}" --log-opts=--all "$source_dir"
    ;;
  gitleaks-default)
    # Backyard's go-run invocation omitted --log-opts, so Gitleaks used its versioned default.
    run_gitleaks "$scanner" git "${common_flags[@]}" "$source_dir"
    ;;
  event-range|website-snapshot)
    [[ "$head" =~ $sha_pattern && "$head" == "${SCAN_HEAD_SHA:-}" ]] ||
      fail 'The checkout does not match the event source commit.'

    policy_commit=$head
    range=''
    case "${EVENT_NAME:-}" in
      pull_request|pull_request_target)
        base_sha=${PR_BASE_SHA:-}
        [[ "$base_sha" =~ $sha_pattern ]] || fail 'The pull request base commit is unavailable.'
        git -C "$source_dir" cat-file -e "$base_sha^{commit}" 2>/dev/null ||
          fail 'The pull request base commit is unavailable.'
        ancestor=$(git -C "$source_dir" merge-base "$base_sha" "$head") ||
          fail 'The pull request has no available merge base.'
        range="$ancestor..$head"
        policy_commit=$base_sha
        ;;
      push)
        before_sha=${PUSH_BEFORE_SHA:-}
        if [[ "$before_sha" == "$zero_sha" ]]; then
          range=$head
        else
          [[ "$before_sha" =~ $sha_pattern ]] || fail 'The previous push commit is unavailable.'
          git -C "$source_dir" cat-file -e "$before_sha^{commit}" 2>/dev/null ||
            fail 'The previous push commit is unavailable.'
          range="$before_sha..$head"
          policy_commit=$before_sha
        fi
        ;;
      schedule|workflow_dispatch)
        enrollment_commit=${ENROLLMENT_COMMIT:-}
        if [[ -n "$enrollment_commit" ]]; then
          [[ "$enrollment_commit" =~ $sha_pattern ]] ||
            fail 'The Gitleaks enrollment commit is invalid.'
          git -C "$source_dir" cat-file -e "$enrollment_commit^{commit}" 2>/dev/null ||
            fail 'The Gitleaks enrollment commit is unavailable.'
          git -C "$source_dir" merge-base --is-ancestor "$enrollment_commit" "$head" ||
            fail 'The source does not descend from Gitleaks enrollment.'
          range="$enrollment_commit..$head"
          policy_commit=$enrollment_commit
        fi
        ;;
    esac

    if ! git -C "$source_dir" show "$policy_commit:.gitleaks.toml" > "$scan_dir/config.toml" 2>/dev/null; then
      printf '[extend]\nuseDefault = true\n' > "$scan_dir/config.toml"
    fi
    if ! git -C "$source_dir" show "$policy_commit:.gitleaksignore" > "$scan_dir/.gitleaksignore" 2>/dev/null; then
      : > "$scan_dir/.gitleaksignore"
    fi
    policy_flags=(
      --config "$scan_dir/config.toml"
      --gitleaks-ignore-path "$scan_dir/.gitleaksignore"
      --ignore-gitleaks-allow
      "${common_flags[@]}"
    )

    if [[ -n "$range" ]]; then
      printf 'Scanning Git history range %s\n' "$range"
      run_gitleaks "$scanner" git "${policy_flags[@]}" --log-opts="--full-history -m $range" "$source_dir"
    else
      printf 'Scanning checked-out source at %s\n' "$head"
      source_tree="$scan_dir/source"
      mkdir -- "$source_tree"
      GIT_INDEX_FILE="$scan_dir/index" git -C "$source_dir" read-tree "$head"
      GIT_INDEX_FILE="$scan_dir/index" git -C "$source_dir" checkout-index --all --prefix="$source_tree/"

      if [[ "$policy_profile" == website-snapshot ]] &&
        git -C "$source_dir" show "$head:.github/gitleaks-snapshot.tsv" > "$scan_dir/snapshot.tsv" 2>/dev/null; then
        while IFS=$'\t' read -r expected file rule line extra; do
          [[ "$expected" =~ ^[0-9a-f]{64}$ && "$rule" =~ ^[a-z0-9-]+$ &&
            "$line" =~ ^[1-9][0-9]*$ && -z "${extra:-}" ]] ||
            fail 'Invalid Gitleaks snapshot fingerprint.'
          [[ "$file" =~ ^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$ &&
            "/$file/" != *'/../'* && "/$file/" != *'/./'* ]] ||
            fail 'Invalid Gitleaks snapshot path.'
          path="$source_tree/$file"
          [[ -f "$path" && ! -L "$path" ]] || continue
          actual=$(sha256sum < "$path")
          if [[ "${actual%% *}" == "$expected" ]]; then
            printf '%s:%s:%s\n' "$file" "$rule" "$line" >> "$scan_dir/.gitleaksignore"
          fi
        done < "$scan_dir/snapshot.tsv"
      fi

      (
        cd -- "$source_tree"
        run_gitleaks "$scanner" dir "${policy_flags[@]}" .
      )
    fi
    ;;
esac
