#!/usr/bin/env bash
# Prepare a release: set the version, add release notes, test, and optionally
# build the packages. It never commits, tags or pushes; it prints the git
# commands to run once you are happy with the result.
#
#   scripts/release.sh 0.1.1                       # notes drafted from git log, opened in $EDITOR
#   scripts/release.sh 0.1.1 -m "Fix X" -m "Add Y" # notes given; no editor
#   scripts/release.sh 0.1.1 --build               # ... then build all packages
#
# Options:
#   -m NOTE        a release note (repeatable); skips the editor
#   --build        run scripts/package.sh afterwards (ONLY=... is honoured)
#   --skip-tests   don't run the Rust and solver tests first
#   --allow-dirty  allow uncommitted changes (they will end up in the release)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.."; pwd)"
cd "$ROOT"

die() { echo "release: $*" >&2; exit 1; }

VERSION=""
NOTES=()
BUILD=0
TESTS=1
DIRTY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    -m) [[ $# -ge 2 ]] || die "-m needs a note"; NOTES+=("$2"); shift 2 ;;
    --build) BUILD=1; shift ;;
    --skip-tests) TESTS=0; shift ;;
    --allow-dirty) DIRTY=1; shift ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) [[ -z "$VERSION" ]] || die "only one version, please"; VERSION="$1"; shift ;;
  esac
done

[[ -n "$VERSION" ]] || die "usage: scripts/release.sh VERSION [-m NOTE]... [--build]"
# Plain X.Y.Z: also a valid Debian upstream version, sorting as expected.
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version must look like 1.2.3"

CURRENT="$(sed -n 's/^version = "\(.*\)"/\1/p' core/Cargo.toml | head -n1)"
dpkg --compare-versions "$VERSION" gt "$CURRENT" || die "$VERSION is not newer than $CURRENT"
if git rev-parse -q --verify "refs/tags/$VERSION" >/dev/null; then
  die "tag $VERSION already exists"
fi
if [[ $DIRTY -eq 0 && -n "$(git status --porcelain)" ]]; then
  die "uncommitted changes; commit them first (or --allow-dirty)"
fi
grep -q "^## $VERSION " CHANGELOG.md && die "CHANGELOG.md already has $VERSION"

# --- Release notes ---------------------------------------------------------
NOTES_FILE="$(mktemp)"
trap 'rm -f "$NOTES_FILE"' EXIT
if [[ ${#NOTES[@]} -gt 0 ]]; then
  printf -- '- %s\n' "${NOTES[@]}" > "$NOTES_FILE"
else
  last="$(git describe --tags --abbrev=0 2>/dev/null || true)"
  {
    echo "# Release notes for Coleice $VERSION, one \"- \" item each."
    echo "# Lines starting with # are dropped. Save an empty file to abort."
    echo "# Commits since ${last:-the beginning}:"
    echo
    git log --no-merges --format='- %s' ${last:+"$last"..HEAD}
  } > "$NOTES_FILE"
  "${VISUAL:-${EDITOR:-sensible-editor}}" "$NOTES_FILE"
  sed -i '/^#/d' "$NOTES_FILE"
fi
grep -q '^- ' "$NOTES_FILE" || die "no release notes, nothing changed"

# --- Version and changelog -------------------------------------------------
for toml in core/Cargo.toml tools/Cargo.toml; do
  # The first `version =` line is the package's own.
  sed -i "0,/^version = \".*\"/s//version = \"$VERSION\"/" "$toml"
done
cargo update --workspace --quiet 2>/dev/null || cargo update --workspace --offline --quiet
grep -A1 '^name = "coleice' Cargo.lock | grep -q "version = \"$VERSION\"" || die "Cargo.lock not updated"

{
  sed -n '1,/^## /{/^## /!p}' CHANGELOG.md
  echo "## $VERSION ($(date +%Y-%m-%d))"
  echo
  sed -e '/^[[:space:]]*$/d' "$NOTES_FILE"
  echo
  sed -n '/^## /,$p' CHANGELOG.md
} > CHANGELOG.md.new
mv CHANGELOG.md.new CHANGELOG.md

echo "==> Version $CURRENT -> $VERSION"
sed -n "/^## $VERSION /,/^## /p" CHANGELOG.md | sed '$d'

# --- Checks ----------------------------------------------------------------
if [[ $TESTS -eq 1 ]]; then
  echo "==> Tests"
  cargo test --release --locked --quiet
  if command -v node >/dev/null; then node tests/solver.test.js; fi
fi

if [[ $BUILD -eq 1 ]]; then
  echo "==> Building packages"
  ./scripts/package.sh
fi

cat <<EOF

Release $VERSION prepared; nothing has been committed. Review with:
  git diff

Then:
  git commit -am "Release $VERSION"
  git tag -a $VERSION -m "Coleice $VERSION"
  git push && git push origin $VERSION
EOF
[[ $BUILD -eq 1 ]] || echo "  ./scripts/package.sh       # build/<codename>/*_${VERSION}-*.deb"
echo "  ./scripts/publish.sh       # add $VERSION to the apt repository"
