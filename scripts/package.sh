#!/usr/bin/env bash

set -euo pipefail

# Matrix of base images with their distro codenames (image|codename).
# Each distribution ships its own nginx (and nginx ABI), so each gets its own
# build. Ubuntu 22.04 (jammy) is not listed: its nginx 1.18 predates the
# nginx-dev package that third-party modules build against.
BASE_MATRIX=(
  "debian:13|trixie"
  "debian:12|bookworm"
  "ubuntu:26.04|resolute"
  "ubuntu:24.04|noble"
)

# Unique package rebuild identifier.
BUILD_ID="${BUILD_ID:-$(date -u +%Y%m%d%H%M%S)}"

# Where to put artifacts on the host
OUT_DIR="${OUT_DIR:-"$(cd "$(dirname "$0")/.."; pwd)/build"}"

# Docker binary
DOCKER_BIN="${DOCKER_BIN:-docker}"

# Pass extra args to `docker build` if needed
EXTRA_BUILD_ARGS=${EXTRA_BUILD_ARGS:-}

# Only build these codenames (space-separated), e.g. ONLY="trixie bookworm"
ONLY="${ONLY:-}"

# The version being built, from core/Cargo.toml.
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$(dirname "$0")/../core/Cargo.toml" | head -n1)"

export DOCKER_BUILDKIT=1

# Always run from scripts/ so relative paths work the same
cd "$(dirname "$0")"

# Dockerfile is in parent; use repo root as build context
DOCKERFILE="../Dockerfile"
CONTEXT=".."

mkdir -p "$OUT_DIR"

echo "==> Version: $VERSION"
echo "==> Output directory: $OUT_DIR"
echo "==> Dockerfile: $DOCKERFILE (context: $CONTEXT)"
echo "==> Base matrix:"
printf '    - %s\n' "${BASE_MATRIX[@]}"

for entry in "${BASE_MATRIX[@]}"; do
  IFS='|' read -r BASE_IMAGE CODENAME <<<"$entry"

  if [[ -n "$ONLY" && " $ONLY " != *" $CODENAME "* ]]; then
    continue
  fi

  TAG="pkg-coleice-${CODENAME}"
  DEST_DIR="${OUT_DIR}/${CODENAME}"

  echo
  echo "==== Building: base=${BASE_IMAGE} (${CODENAME}) -> tag=${TAG}"
  echo "     Artifacts -> ${DEST_DIR}"
  mkdir -p "${DEST_DIR}"

  if compgen -G "${DEST_DIR}/*_${VERSION}-*.deb" >/dev/null; then
    echo "${VERSION} for ${CODENAME} already built in ${DEST_DIR}"
    continue
  fi

  $DOCKER_BIN build \
      -f "${DOCKERFILE}" \
      --build-arg "BASE_IMAGE=${BASE_IMAGE}" \
      --build-arg "BUILD_ID=${BUILD_ID}" \
      --progress=plain \
      -t "${TAG}" \
      ${EXTRA_BUILD_ARGS} \
      "${CONTEXT}"

  # Export /dist/ from the image to the host
  CID="$($DOCKER_BIN create "${TAG}" sh -c 'exit 0')"
  if ! $DOCKER_BIN cp "${CID}:/dist/." "${DEST_DIR}/"; then
    echo "!! No /dist found in image ${TAG}."
  elif compgen -G "${DEST_DIR}/*.deb" >/dev/null; then
    echo "==> Collected $(ls -1 "${DEST_DIR}"/*.deb | wc -l | tr -d ' ') .deb files"
  else
    echo "!! No .deb files found for ${TAG} after copy."
  fi
  $DOCKER_BIN rm -f "${CID}" >/dev/null
done

echo
echo "   Done. All artifacts are under: ${OUT_DIR}"
echo "   Structure: build/<codename>/*.deb"
