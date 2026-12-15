#!/usr/bin/env bash
# Add the built packages of the current version (core/Cargo.toml) to the apt
# repository. Older builds left in build/ are ignored.

set -eoux pipefail

OUT_DIR="${OUT_DIR:-"$(cd "$(dirname "$0")/.."; pwd)/build"}"
REPO_DIR="${REPO_DIR:-/home/user/git/repo}"
VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$(dirname "$0")/../core/Cargo.toml" | head -n1)}"

for CODENAME in trixie bookworm resolute noble; do
  # feed all .deb of this version for that codename into the repo
  if compgen -G "${OUT_DIR}/${CODENAME}/*_${VERSION}-*.deb" >/dev/null 2>&1; then
    find "${OUT_DIR}/${CODENAME}" -name "*_${VERSION}-*.deb" -print0 \
      | xargs -0 -n1 reprepro -b "$REPO_DIR" includedeb "$CODENAME"
  fi
done
