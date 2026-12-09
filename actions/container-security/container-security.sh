#!/usr/bin/env bash
set -euo pipefail

error() {
  echo "::error::$1" >&2
  exit 2
}

validate() {
  : "${SECURITY_PHASE:?}" "${SECURITY_PROFILE:?}" "${SECURITY_REPORT_DIRECTORY:?}"
  [[ "$SECURITY_REPORT_DIRECTORY" != *$'\n'* && "$SECURITY_REPORT_DIRECTORY" != *$'\r'* ]] || \
    error "report-directory must be a single-line path"

  case "$SECURITY_PROFILE" in
    anchore-syft-0.24.4-grype-7.4.3-upload-7.0.2|\
    anchore-syft-0.24.4-grype-7.4.3-upload-7.0.2-full-3-day|\
    anchore-syft-0.24.4-grype-7.4.3-upload-7.0.2-qualification|\
    anchore-syft-0.24.4-grype-7.4.2-upload-7.0.2-qualification|\
    anchore-syft-0.24.4-grype-7.4.2-upload-7.0.2|\
    anchore-syft-0.24.4-grype-7.4.3-upload-7.0.2-partial-minimized|\
    anchore-syft-0.24.4-grype-7.4.2-upload-7.0.2-partial-minimized|\
    anchore-syft-0.24.3-grype-7.4.2-upload-7.0.1-partial-minimized|\
    anchore-syft-0.24.3-grype-7.4.2-upload-7.0.1) ;;
    anchore-syft-0.24.3-grype-7.4.2-upload-7.0.1-caller-retention|\
    anchore-syft-0.24.4-grype-7.4.3-upload-7.0.2-caller-retention)
      [[ "$SECURITY_PHASE" == scan ]] || error "Caller-retained reporting is supported only for scans"
      ;;
    *) error "Unsupported fixed container-security profile" ;;
  esac

  case "$SECURITY_PHASE" in
    prepare)
      : "${SECURITY_PUBLISH:?}"
      [[ "$SECURITY_PUBLISH" == true || "$SECURITY_PUBLISH" == false ]] || \
        error "publish-enabled must be true or false"
      if [[ "$SECURITY_PUBLISH" == true ]]; then
        : "${SECURITY_RELEASE_TAGS:?}"
      fi
      ;;
    scan)
      : "${SECURITY_IMAGE:?}" "${SECURITY_PLATFORMS:?}" "${SECURITY_ARTIFACT_NAME:?}"
      [[ "$SECURITY_ARTIFACT_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || \
        error "artifact-name must be a safe 1-128 character suffix"
      if [[ "$SECURITY_PROFILE" == *-partial-minimized ]]; then
        [[ "$SECURITY_ARTIFACT_NAME" =~ ^[a-z0-9][a-z0-9-]{0,63}$ ]] || \
          error "The scan purpose must be a lowercase 1-64 character suffix"
      fi
      if [[ -n "${SECURITY_REPORT_REVISION:-}" && ! "$SECURITY_REPORT_REVISION" =~ ^[a-f0-9]{40}$ ]]; then
        error "revision must be an exact 40-character source SHA"
      fi
      ;;
    publish)
      : "${SECURITY_IMAGE:?}"
      [[ "$SECURITY_IMAGE" =~ ^ghcr\.io/[a-zA-Z0-9._/-]+@sha256:[a-f0-9]{64}$ ]] || \
        error "publish requires an immutable GHCR sha256 digest"
      ;;
    *) error "phase must be prepare, scan, or publish" ;;
  esac
}

prepare() {
  : "${SECURITY_REPORT_DIRECTORY:?}" "${SECURITY_PUBLISH:?}" "${GITHUB_OUTPUT:?}"
  mkdir -p "$SECURITY_REPORT_DIRECTORY"
  archive="$SECURITY_REPORT_DIRECTORY.oci.tar"
  repository="container-security-local"
  : > "$SECURITY_REPORT_DIRECTORY/release-tags.txt"

  if [[ "$SECURITY_PUBLISH" == true ]]; then
    : "${SECURITY_RELEASE_TAGS:?}"
    repository=""
    while IFS= read -r tag; do
      [[ -z "$tag" ]] && continue
      [[ "$tag" =~ ^ghcr\.io/[a-zA-Z0-9._/-]+:[a-zA-Z0-9_.-]+$ ]] || \
        error "Unsupported release tag"
      candidate="${tag%:*}"
      if [[ -n "$repository" && "$candidate" != "$repository" ]]; then
        error "One build must publish to one image repository"
      fi
      repository="$candidate"
      printf '%s\n' "$tag" >> "$SECURITY_REPORT_DIRECTORY/release-tags.txt"
    done <<< "$SECURITY_RELEASE_TAGS"
    [[ -s "$SECURITY_REPORT_DIRECTORY/release-tags.txt" ]] || \
      error "publish-enabled requires at least one release tag"
    exporter='type=image,push-by-digest=true,name-canonical=true,push=true'
  else
    exporter="type=oci,dest=$archive"
  fi

  printf 'repository=%s\nexporter=%s\narchive=%s\n' \
    "$repository" "$exporter" "$archive" >> "$GITHUB_OUTPUT"
}

scan() {
  : "${SECURITY_IMAGE:?}" "${SECURITY_PLATFORMS:?}" \
    "${SECURITY_REPORT_DIRECTORY:?}" "${SYFT_CMD:?}" "${GRYPE_CMD:?}"
  [[ -x "$SYFT_CMD" ]] || error "The pinned Syft executable is unavailable"
  [[ -x "$GRYPE_CMD" ]] || error "The pinned Grype executable is unavailable"

  mkdir -p "$SECURITY_REPORT_DIRECTORY"
  printf '%s\n' "$SECURITY_IMAGE" > "$SECURITY_REPORT_DIRECTORY/scanned-image.txt"
  printf '%s\n' "$SECURITY_PLATFORMS" > "$SECURITY_REPORT_DIRECTORY/scanned-platforms.txt"
  : > "$SECURITY_REPORT_DIRECTORY/gate.txt"
  # Explicit empty configurations prevent project ignore rules from silently
  # excluding findings or turning this into an only-fixed scan.
  printf '{}\n' > "$SECURITY_REPORT_DIRECTORY/syft-config.yaml"
  printf '{}\n' > "$SECURITY_REPORT_DIRECTORY/grype-config.yaml"
  export SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false
  export GRYPE_DB_AUTO_UPDATE=true GRYPE_DB_VALIDATE_AGE=true

  failed=0
  count=0
  IFS=',' read -r -a platforms <<< "${SECURITY_PLATFORMS//$'\n'/,}"
  for platform in "${platforms[@]}"; do
    platform="${platform//[[:space:]]/}"
    [[ "$platform" =~ ^linux/(amd64|arm64)(/v[0-9]+)?$ ]] || \
      error "Unsupported or empty image platform"
    count=$((count + 1))
    suffix="${platform//\//-}"
    sbom="$SECURITY_REPORT_DIRECTORY/$suffix.syft.json"
    report="$SECURITY_REPORT_DIRECTORY/$suffix.grype.json"
    echo "Generating SBOM and scanning $platform"

    if ! "$SYFT_CMD" scan "$SECURITY_IMAGE" --platform "$platform" \
      --config "$SECURITY_REPORT_DIRECTORY/syft-config.yaml" \
      --output "syft-json=$sbom"; then
      echo "Syft failed for $platform" >&2
      printf '%s FAIL syft\n' "$platform" >> "$SECURITY_REPORT_DIRECTORY/gate.txt"
      failed=1
      continue
    fi

    if "$GRYPE_CMD" "sbom:$sbom" --config "$SECURITY_REPORT_DIRECTORY/grype-config.yaml" \
      --fail-on high --output json --file "$report"; then
      printf '%s PASS\n' "$platform" >> "$SECURITY_REPORT_DIRECTORY/gate.txt"
    else
      status=$?
      printf '%s FAIL exit=%s\n' "$platform" "$status" >> "$SECURITY_REPORT_DIRECTORY/gate.txt"
      echo "Grype failed for $platform (exit $status)" >&2
      failed=1
    fi
  done
  [[ "$count" -gt 0 ]] || error "At least one image platform is required"
  [[ "$failed" == 0 ]] || exit 1
}

minimize_standard() {
  : "${SECURITY_REPORT_DIRECTORY:?}" "${SECURITY_PLATFORMS:?}" \
    "${SECURITY_IMAGE:?}" "${SECURITY_ACTION_PATH:?}" "${GITHUB_OUTPUT:?}"
  platforms=()
  IFS=',' read -r -a platforms <<< "${SECURITY_PLATFORMS//$'\n'/,}"
  args=(python3 "$SECURITY_ACTION_PATH/minimize-security-reports.py")
  count=0
  for platform in "${platforms[@]}"; do
    platform="${platform//[[:space:]]/}"
    [[ "$platform" =~ ^linux/(amd64|arm64)(/v[0-9]+)?$ ]] || \
      error "Unsupported image platform while preparing retained findings"
    suffix="${platform//\//-}"
    report="$SECURITY_REPORT_DIRECTORY/$suffix.grype.json"
    if [[ ! -s "$report" ]]; then
      echo "::notice::Complete Grype reports are not available for every platform; no findings artifact is emitted."
      return 0
    fi
    args+=(--input "$report")
    count=$((count + 1))
  done
  (( count > 0 )) || error "No image platforms were configured for retained findings"
  args+=(--output "$RUNNER_TEMP/security-high-critical.json"
    --repository "$GITHUB_REPOSITORY"
    --revision "${SECURITY_REPORT_REVISION:-$GITHUB_SHA}"
    --image "$SECURITY_IMAGE" --platform "$SECURITY_PLATFORMS")
  "${args[@]}"
  echo "available=true" >> "$GITHUB_OUTPUT"
}

minimize_qualification() {
  : "${SECURITY_REPORT_DIRECTORY:?}" "${SECURITY_IMAGE:?}" \
    "${SECURITY_ARTIFACT_NAME:?}" "${SECURITY_REPORT_REVISION:?}" \
    "${SECURITY_ACTION_PATH:?}" "${GITHUB_REPOSITORY:?}"

  if [[ -n "${QUAL_LOG_PATH:-}" ]]; then
    gate_status=UNAVAILABLE
    if [[ -s "$SECURITY_REPORT_DIRECTORY/gate.txt" ]]; then
      if grep -q ' FAIL' "$SECURITY_REPORT_DIRECTORY/gate.txt"; then
        gate_status=FAIL
      else
        gate_status=PASS
      fi
    fi
    printf '%s\n' \
      "QUAL_SECURITY_GATE_$gate_status phase=$QUAL_PHASE run=$GITHUB_RUN_ID trial=$QUAL_TRIAL_ID slot=$QUAL_SLOT build=${SECURITY_REPORT_DIRECTORY##*/} image=$SECURITY_IMAGE source_sha=$SECURITY_REPORT_REVISION" \
      | tee -a "$QUAL_LOG_PATH"
  fi

  minimize_available_reports warn
}

minimize_available_reports() {
  : "${SECURITY_REPORT_DIRECTORY:?}" "${SECURITY_ARTIFACT_NAME:?}" \
    "${SECURITY_REPORT_REVISION:?}" "${SECURITY_ACTION_PATH:?}" "${GITHUB_REPOSITORY:?}"
  [[ "$SECURITY_ARTIFACT_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || \
    error "artifact-name must be a safe 1-128 character suffix"
  mkdir -p "$RUNNER_TEMP"
  minimized_report="$RUNNER_TEMP/security-high-critical-${SECURITY_ARTIFACT_NAME}.min.json"
  shopt -s nullglob
  reports=("$SECURITY_REPORT_DIRECTORY"/*.grype.json)
  if ((${#reports[@]} == 0)); then
    if [[ "$1" == require ]]; then
      error "No Grype JSON report is available for minimization"
    fi
    echo "No Grype JSON report is available for minimization"
    return 0
  fi

  args=(python3 "$SECURITY_ACTION_PATH/minimize-security-reports.py"
    --output "$minimized_report"
    --repository "$GITHUB_REPOSITORY"
    --revision "$SECURITY_REPORT_REVISION")
  for report in "${reports[@]}"; do args+=(--input "$report"); done
  "${args[@]}"
}

minimize() {
  case "${SECURITY_PROFILE:-}" in
    anchore-syft-0.24.4-grype-7.4.3-upload-7.0.2-qualification|\
    anchore-syft-0.24.4-grype-7.4.2-upload-7.0.2-qualification)
      minimize_qualification
      ;;
    anchore-syft-0.24.4-grype-7.4.3-upload-7.0.2-partial-minimized|\
    anchore-syft-0.24.4-grype-7.4.2-upload-7.0.2-partial-minimized|\
    anchore-syft-0.24.3-grype-7.4.2-upload-7.0.1-partial-minimized)
      [[ "${SECURITY_ARTIFACT_NAME:-}" =~ ^[a-z0-9][a-z0-9-]{0,63}$ ]] || \
        error "The scan purpose must be a lowercase 1-64 character suffix"
      minimize_available_reports require
      ;;
    anchore-syft-0.24.4-grype-7.4.3-upload-7.0.2-full-3-day)
      error "The full-report profile does not minimize reports"
      ;;
    *-caller-retention)
      error "The caller retains reports for this profile"
      ;;
    *)
      minimize_standard
      ;;
  esac
}

publish() {
  : "${SECURITY_IMAGE:?}" "${SECURITY_REPORT_DIRECTORY:?}" "${GITHUB_OUTPUT:?}"
  [[ "$SECURITY_IMAGE" =~ ^ghcr\.io/[a-zA-Z0-9._/-]+@sha256:[a-f0-9]{64}$ ]] || \
    error "Publication requires an immutable GHCR digest"
  [[ -s "$SECURITY_REPORT_DIRECTORY/gate.txt" && \
     -s "$SECURITY_REPORT_DIRECTORY/scanned-image.txt" && \
     -s "$SECURITY_REPORT_DIRECTORY/scanned-platforms.txt" && \
     -s "$SECURITY_REPORT_DIRECTORY/release-tags.txt" ]] || \
    error "Missing successful security gate evidence or release tags"
  [[ "$(cat "$SECURITY_REPORT_DIRECTORY/scanned-image.txt")" == "registry:$SECURITY_IMAGE" ]] || \
    error "Gate evidence belongs to a different image"
  if grep -q ' FAIL' "$SECURITY_REPORT_DIRECTORY/gate.txt"; then
    error "Failed security gate prevents release tagging"
  fi

  platforms_text="$(<"$SECURITY_REPORT_DIRECTORY/scanned-platforms.txt")"
  platforms_text="${platforms_text//$'\n'/,}"
  IFS=',' read -r -a platforms <<< "$platforms_text"
  count=0
  for platform in "${platforms[@]}"; do
    platform="${platform//[[:space:]]/}"
    [[ "$platform" =~ ^linux/(amd64|arm64)(/v[0-9]+)?$ ]] || \
      error "Invalid scanned-platform evidence"
    grep -Fqx "$platform PASS" "$SECURITY_REPORT_DIRECTORY/gate.txt" || \
      error "Every declared platform must pass before release tagging"
    count=$((count + 1))
  done
  [[ "$count" -gt 0 ]] || error "No scanned platform evidence was recorded"

  args=(docker buildx imagetools create --prefer-index=false)
  while IFS= read -r tag; do
    [[ -z "$tag" ]] && continue
    [[ "$tag" =~ ^ghcr\.io/[a-zA-Z0-9._/-]+:[a-zA-Z0-9_.-]+$ ]] || \
      error "Unsupported release tag in prepared evidence"
    [[ "${tag%:*}" == "${SECURITY_IMAGE%@*}" ]] || \
      error "Release tag repository differs from the scanned image"
    args+=(--tag "$tag")
  done < "$SECURITY_REPORT_DIRECTORY/release-tags.txt"
  [[ "${#args[@]}" -gt 5 ]] || error "No release tags were prepared"

  published="$SECURITY_REPORT_DIRECTORY/published-digests.txt"
  : > "$published"
  "${args[@]}" "$SECURITY_IMAGE"
  digest="${SECURITY_IMAGE##*@}"
  while IFS= read -r tag; do
    [[ -z "$tag" ]] && continue
    actual="$(docker buildx imagetools inspect "$tag" --format '{{.Manifest.Digest}}')"
    [[ "$actual" == "$digest" ]] || {
      echo "::error::Published digest differs from scanned image for $tag" >&2
      exit 3
    }
    printf '%s %s\n' "$tag" "$actual" >> "$published"
  done < "$SECURITY_REPORT_DIRECTORY/release-tags.txt"
  printf 'published_digests_file=%s\n' "$published" >> "$GITHUB_OUTPUT"
}

case "${1:-}" in
  validate) validate ;;
  prepare) prepare ;;
  scan) scan ;;
  minimize) minimize ;;
  publish) publish ;;
  *) error "Usage: $0 validate|prepare|scan|minimize|publish" ;;
esac
