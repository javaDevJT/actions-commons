#!/usr/bin/env bash
set -euo pipefail

: "${GITLEAKS_BIN:?}" "${GITLEAKS_VERSION:?}" "${GITLEAKS_CONFIG:?}" "${GITLEAKS_REPORT:?}" "${GITHUB_EVENT_NAME:?}" "${GITHUB_EVENT_PATH:?}"

fail() {
  echo "$1" >&2
  exit 2
}

[[ "$GITLEAKS_VERSION" == '8.30.0' ]] || fail 'Quarterback Gitleaks must remain pinned to version 8.30.0.'
[[ "$GITLEAKS_BIN" == "$RUNNER_TEMP/qb-release-tools/gitleaks" && -f "$GITLEAKS_BIN" && -x "$GITLEAKS_BIN" && ! -L "$GITLEAKS_BIN" ]] || \
  fail 'Gitleaks must use the checksum-verified Quarterback private-tools executable.'
[[ "$GITLEAKS_CONFIG" == "$GITHUB_WORKSPACE/.gitleaks.toml" && -f "$GITLEAKS_CONFIG" && ! -L "$GITLEAKS_CONFIG" ]] || \
  fail 'Gitleaks must use the checked-out Quarterback configuration.'
version_output="$("$GITLEAKS_BIN" --version)" || fail 'Could not read the verified Gitleaks version.'
actual_version="${version_output##* }"
[[ "$actual_version" == "$GITLEAKS_VERSION" ]] || fail 'The verified Gitleaks binary version does not match the caller version.'

mkdir -p "$(dirname "$GITLEAKS_REPORT")"
args=(git --config "$GITLEAKS_CONFIG" --redact --verbose --exit-code 2 --report-format json --report-path "$GITLEAKS_REPORT" --log-level debug)

valid_sha() {
  [[ "$1" =~ ^[a-f0-9]{40}$ ]]
}

scan_range() {
  local range="$1"
  local expected_head="$2"
  local count

  count="$(git rev-list --count "$range")" || fail 'Could not enumerate the selected Gitleaks commit range.'
  [[ "$count" =~ ^[0-9]+$ ]] || fail 'Git returned an invalid Gitleaks commit count.'
  if ((count == 0)); then
    printf '[]\n' > "$GITLEAKS_REPORT"
    exit 0
  fi
  if ! git rev-list "$range" | grep -Fx "$expected_head" >/dev/null; then
    fail 'The selected Gitleaks range does not include the checked source commit.'
  fi

  # Scan the complete newly reachable DAG and every merge parent, including
  # side-parent commits and conflict-resolution lines.
  args+=(--log-opts="--full-history -m $range")
}

case "$GITHUB_EVENT_NAME" in
  push)
    read -r before after < <(node - "$GITHUB_EVENT_PATH" <<'NODE'
const fs = require('node:fs');
const event = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
if (typeof event.before === 'string' && typeof event.after === 'string') {
  process.stdout.write(`${event.before} ${event.after}\n`);
}
NODE
    ) || fail 'Push event does not contain before and after commit SHAs.'
    valid_sha "${GITHUB_SHA:-}" || fail 'GITHUB_SHA must be a full commit SHA for push scanning.'
    valid_sha "$after" || fail 'Push event after SHA is invalid.'
    [[ "$after" == "$GITHUB_SHA" ]] || fail 'Push event after SHA differs from GITHUB_SHA.'
    git cat-file -e "$after^{commit}" || fail 'Push event after commit is missing from the checkout.'
    checked_head="$(git rev-parse --verify 'HEAD^{commit}')" || fail 'Could not resolve the checked-out commit.'
    [[ "$checked_head" == "$after" ]] || fail 'The checkout is not the exact pushed source commit.'

    if [[ "$before" =~ ^0{40}$ ]]; then
      scan_range "$after" "$after"
    else
      valid_sha "$before" || fail 'Push event before SHA is invalid.'
      git cat-file -e "$before^{commit}" || fail 'Push event before commit is missing from the checkout.'
      scan_range "$before..$after" "$after"
    fi
    ;;
  pull_request)
    read -r base head < <(node - "$GITHUB_EVENT_PATH" <<'NODE'
const fs = require('node:fs');
const event = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const base = event.pull_request?.base?.sha;
const head = event.pull_request?.head?.sha;
if (base && head) process.stdout.write(`${base} ${head}\n`);
NODE
    ) || fail 'Pull request event does not contain base and head commit SHAs.'
    valid_sha "$base" && valid_sha "$head" || fail 'Pull request base/head commit SHAs are invalid.'
    git cat-file -e "$base^{commit}" || fail 'Pull request base commit is missing from the checkout.'
    git cat-file -e "$head^{commit}" || fail 'Pull request head commit is missing from the checkout.'
    merge_base="$(git merge-base "$base" "$head")" || fail 'Could not find the pull request merge base.'
    valid_sha "$merge_base" || fail 'Git returned an invalid pull request merge base.'
    scan_range "$merge_base..$head" "$head"
    ;;
  schedule|workflow_dispatch)
    # The versioned default git-log mode scans full repository history.
    ;;
  *)
    fail "Unsupported Gitleaks event: $GITHUB_EVENT_NAME"
    ;;
esac

exec "$GITLEAKS_BIN" "${args[@]}" .
