#!/usr/bin/env bash
# Render debian/*.in for the distribution this runs on.
set -euo pipefail

cd "$(dirname "$0")/.."

if command -v lsb_release >/dev/null 2>&1; then
  DIST_CODENAME="${DIST_CODENAME:-$(lsb_release -sc)}"
else
  . /etc/os-release 2>/dev/null || true
  DIST_CODENAME="${DIST_CODENAME:-${VERSION_CODENAME:-unknown}}"
fi

MAINT_NAME="${MAINT_NAME:-Miguel Jacq}"
MAINT_EMAIL="${MAINT_EMAIL:-mig@mig5.net}"
HOMEPAGE="${HOMEPAGE:-https://git.mig5.net/mig5/coleice}"
DATE_RFC2822="$(date -R)"
BUILD_ID="${BUILD_ID:-$(date -u +%Y%m%d%H%M%S)}"

UPSTREAM_VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' core/Cargo.toml | head -n1)"
NGINX_DEB_VERSION="$(dpkg-query -W -f='${Version}' nginx-dev)"

# The package is rebuilt for every distribution and nginx ABI; the build ID
# keeps each rebuild newer than the last.
BUILD_ID_DEB="$(printf '%s' "$BUILD_ID" | sed -E 's/[^A-Za-z0-9.+~]/./g')"
PKG_VERSION="${PKG_VERSION:-${UPSTREAM_VERSION}-1+${DIST_CODENAME}.${BUILD_ID_DEB}}"

export DIST_CODENAME MAINT_NAME MAINT_EMAIL HOMEPAGE DATE_RFC2822 BUILD_ID \
  UPSTREAM_VERSION NGINX_DEB_VERSION PKG_VERSION
VARS='${DIST_CODENAME} ${MAINT_NAME} ${MAINT_EMAIL} ${HOMEPAGE} ${DATE_RFC2822} ${BUILD_ID} ${UPSTREAM_VERSION} ${NGINX_DEB_VERSION} ${PKG_VERSION}'

render() {
  envsubst "$VARS" < "$1" > "$2"
}

render debian/changelog.in     debian/changelog
render debian/control.in       debian/control
render debian/copyright.in     debian/copyright
render debian/tests/control.in debian/tests/control

head -n1 debian/changelog | grep -Eq '^coleice \([0-9][^)]*\) [a-z]+; urgency=' \
  || { echo "ERROR: invalid debian/changelog header:"; head -n3 debian/changelog; exit 1; }
if grep -q '\${[A-Z0-9_]\+}' debian/changelog debian/control debian/copyright; then
  echo "ERROR: unsubstituted variables remain"; exit 1
fi
echo "Rendered debian/ for coleice ${PKG_VERSION} (nginx ${NGINX_DEB_VERSION})"
