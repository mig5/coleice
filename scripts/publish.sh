#!/usr/bin/env bash
# Add the built packages of the current version (core/Cargo.toml) to the apt
# repository. Older builds left in build/ are ignored.

set -eoux pipefail

OUT_DIR="${OUT_DIR:-"$(cd "$(dirname "$0")/.."; pwd)/build"}"
REPO_DIR="${REPO_DIR:-/home/user/git/repo}"
VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$(dirname "$0")/../core/Cargo.toml" | head -n1)}"

for CODENAME in trixie bookworm resolute noble; do
  DIR="${OUT_DIR}/${CODENAME}"
  SUMS="${DIR}/SHA256SUMS-${VERSION}"
  compgen -G "${DIR}/*_${VERSION}-*.deb" >/dev/null 2>&1 || continue
  # Only what package.sh built and recorded, unchanged since; nothing that
  # merely matches the file name.
  if [ ! -f "$SUMS" ]; then
    echo "publish: ${SUMS} missing; rebuild ${CODENAME} with scripts/package.sh" >&2
    exit 1
  fi
  (cd "$DIR" && sha256sum --strict -c -- "$(basename "$SUMS")")
  awk '{ sub(/^\*/, "", $2); print $2 }' "$SUMS" | while read -r deb; do
    reprepro -b "$REPO_DIR" includedeb "$CODENAME" "${DIR}/${deb}"
  done
done
