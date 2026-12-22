#!/bin/sh
# Pins Intel's shared schema files at a tag (docs/project_structure.md §2.3,
# git-tag distribution). Downloads by the tag's commit, which cannot move, and
# writes intel-schemas/PINNED and intel-schemas/SHA256SUMS. Never edit the
# pinned files by hand; `make schemas-check` (part of verify) enforces this.
#
# Usage: scripts/pin-intel-schemas.sh <tag>     e.g. v0.1.0-next.0
#        scripts/pin-intel-schemas.sh --check   verify SHA256SUMS, exit 1 on drift
set -eu

REPO="SoroSentinel/Sorosentinel-intel"
OUT="$(cd "$(dirname "$0")/.." && pwd)/intel-schemas"
FILES="schemas/jsonschema/ScanReport.json schemas/jsonschema/common.json wording/blocklist.yaml"

if [ "${1:-}" = "--check" ]; then
  cd "$OUT"
  if [ ! -f SHA256SUMS ]; then
    echo "missing $OUT/SHA256SUMS" >&2
    exit 1
  fi
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c SHA256SUMS
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c SHA256SUMS
  else
    echo "no SHA-256 tool found (need shasum or sha256sum)" >&2
    exit 1
  fi
  exit 0
fi

TAG="${1:?usage: $0 <tag> | --check}"

COMMIT=$(git ls-remote "https://github.com/$REPO" "refs/tags/$TAG^{}" | cut -f1)
[ -n "$COMMIT" ] || COMMIT=$(git ls-remote "https://github.com/$REPO" "refs/tags/$TAG" | cut -f1)
case "$COMMIT" in
  [0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) ;;
  *) echo "tag $TAG not found in $REPO" >&2; exit 1 ;;
esac

rm -rf "$OUT"
mkdir -p "$OUT"
for f in $FILES; do
  dest="$OUT/$(basename "$f")"
  curl -fsSL --max-time 30 --max-filesize 1048576 "https://raw.githubusercontent.com/$REPO/$COMMIT/$f" -o "$dest"
done
printf 'repo %s\ntag %s\ncommit %s\n' "$REPO" "$TAG" "$COMMIT" > "$OUT/PINNED"
(cd "$OUT" && for f in $FILES; do shasum -a 256 "$(basename "$f")"; done > SHA256SUMS)
echo "pinned $REPO $TAG ($COMMIT) into intel-schemas/"
