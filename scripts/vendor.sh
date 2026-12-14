#!/usr/bin/env bash
# Download the locked crates into vendor/ and point cargo at them, so that
# the package build can run without network access.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.."; pwd)"
cd "$ROOT"

cargo vendor --locked --versioned-dirs vendor >/dev/null

mkdir -p debian/cargo_home
cat > debian/cargo_home/config.toml <<CONF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "$ROOT/vendor"
CONF
echo "Vendored $(ls vendor | wc -l) crates into $ROOT/vendor"
