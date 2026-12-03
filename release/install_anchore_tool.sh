#!/usr/bin/env bash
set -euo pipefail

tool=$1
version=$2
checksum=$3
image=$4

case "${ARCH:-}" in
  amd64|arm64) ;;
  *) printf 'Unsupported Anchore tool architecture: %s\n' "${ARCH:-unset}" >&2; exit 1 ;;
esac

tools="$RUNNER_TEMP/tools"
work=$(mktemp -d "$RUNNER_TEMP/$tool.XXXXXX")
container=
cleanup() {
  if [[ -n "$container" ]]; then
    docker rm "$container" >/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT

archive="$work/$tool.tar.gz"
if curl -fsSL --proto '=https' --tlsv1.2 --retry 5 --retry-all-errors --retry-delay 10 --retry-max-time 300 \
    --connect-timeout 20 --max-time 120 -o "$archive" \
    "https://github.com/anchore/$tool/releases/download/v$version/${tool}_${version}_linux_${ARCH}.tar.gz"; then
  echo "$checksum  $archive" | sha256sum -c -
  tar -xzf "$archive" -C "$work" "$tool"
  source='GitHub releases'
else
  curl_status=$?
  image_prefix="docker.io/anchore/$tool@sha256:"
  if [[ "$image" != "$image_prefix"* ]] || [[ ! "${image#"$image_prefix"}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Expected a digest-pinned official Docker Hub image for $tool" >&2
    exit 1
  fi
  printf '::warning::%s %s download failed (curl exit %s). Falling back to %s.\n' \
    "$tool" "$version" "$curl_status" "$image" >&2
  for attempt in 1 2 3; do
    if docker pull --platform "linux/$ARCH" "$image"; then
      break
    else
      pull_status=$?
    fi
    if (( attempt == 3 )); then
      exit "$pull_status"
    fi
    sleep 5
  done
  container=$(docker create --pull never --platform "linux/$ARCH" "$image")
  docker cp "$container:/$tool" "$work/$tool"
  docker rm "$container" >/dev/null
  container=
  installed_version=$("$work/$tool" version | awk '$1 == "Version:" { print $2 }')
  if [[ "$installed_version" != "$version" ]]; then
    printf '%s: expected version %s, got %s from %s\n' "$tool" "$version" "$installed_version" "$image" >&2
    exit 1
  fi
  source="Docker Hub ($image)"
fi

mkdir -p "$tools"
mv -f -- "$work/$tool" "$tools/$tool"
if [[ -n "${GITHUB_PATH:-}" ]] && ! grep -Fxq -- "$tools" "$GITHUB_PATH"; then
  printf '%s\n' "$tools" >> "$GITHUB_PATH"
fi
printf -- '- %s %s installed from %s\n' "$tool" "$version" "$source" >> "$GITHUB_STEP_SUMMARY"
