#!/usr/bin/env bash
set -euo pipefail

build=(docker buildx build --platform "$BUILD_PLATFORMS" --progress plain --output "$BUILD_OUTPUT")
if [[ -n "$BUILD_FILE" ]]; then
  build+=(--file "$BUILD_FILE")
fi
if [[ -n "$BUILD_TARGET" ]]; then
  build+=(--target "$BUILD_TARGET")
fi
if [[ -n "$BUILD_NO_CACHE_FILTER" ]]; then
  build+=(--no-cache-filter "$BUILD_NO_CACHE_FILTER")
fi
if [[ -n "$BUILD_METADATA_FILE" ]]; then
  mkdir -p -- "$(dirname -- "$BUILD_METADATA_FILE")"
  build+=(--metadata-file "$BUILD_METADATA_FILE")
fi

append_lines() {
  local line
  while IFS= read -r line; do
    if [[ -n "$line" ]]; then
      build+=("$1" "$line")
    fi
  done <<< "$2"
}

append_lines --tag "$BUILD_TAGS"
append_lines --label "$BUILD_LABELS"
append_lines --build-arg "$BUILD_ARGS"
build+=(-- "$BUILD_CONTEXT")
if [[ -n "$BUILD_LOG_FILE" ]]; then
  mkdir -p -- "$(dirname -- "$BUILD_LOG_FILE")"
  "${build[@]}" 2>&1 | tee -- "$BUILD_LOG_FILE"
else
  "${build[@]}"
fi
