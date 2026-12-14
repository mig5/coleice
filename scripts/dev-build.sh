#!/usr/bin/env bash
# Build the module against the installed nginx-dev headers, the same way
# Debian's nginx_mod debhelper build system does. Output: tmp/build/*.so
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.."; pwd)"
BUILD="${BUILD:-$ROOT/tmp/build}"
NGINX_SRC=/usr/share/nginx/src

cd "$ROOT"
cargo build --release ${CARGO_OFFLINE:+--offline --locked}

mkdir -p "$BUILD"
cd "$NGINX_SRC"
# shellcheck disable=SC1091
. ./conf_flags
./configure \
  --with-cc-opt="$(dpkg-buildflags --get CFLAGS) -fPIC $(dpkg-buildflags --get CPPFLAGS)" \
  --with-ld-opt="$(dpkg-buildflags --get LDFLAGS) -fPIC" \
  "${NGX_CONF_FLAGS[@]}" \
  --add-dynamic-module="$ROOT" \
  --builddir="$BUILD" >"$BUILD/configure.log"
make -f "$BUILD/Makefile" -C "$NGINX_SRC" modules
ls -l "$BUILD"/*.so
