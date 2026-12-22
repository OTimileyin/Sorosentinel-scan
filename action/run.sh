#!/usr/bin/env bash
# Composite-action entry point: obtain a verified scan binary, scan every
# matching WASM module offline, and write one merged SARIF 2.1.0 log.
#
# Security model
#   * The release archive is pinned by tag, checked against the release's
#     SHA256SUMS, and then against the SLSA build provenance attestation
#     produced by .github/workflows/release.yml. Any failure stops the run.
#   * The scan step itself makes no network call: the binary is invoked
#     directly with the local file. scan-cli has no HTTP client and no host
#     execution path; deeper isolation is the sandbox image's job
#     (sandbox/README.md), not a runner action's.
#   * `paths` and every report are hostile input. Paths come from
#     action/glob.mjs, which refuses `..`, absolute paths, symlinks that leave
#     the workspace, and control or bidi characters. Files over Scan's own cap
#     become an unanalyzable SARIF result, never a silent skip.
#
# Exit codes: 0 scanned (per-file analysis errors are SARIF results), 1 a
# download, verification, input or no-match failure, 2 usage.
#
# Environment (set by action.yml):
#   INPUT_VERSION INPUT_PATHS INPUT_SARIF_FILE INPUT_TARGET
#   INPUT_KNOWN_BAD_HASHES INPUT_SCAN_REPOSITORY
#   GITHUB_WORKSPACE RUNNER_TEMP GITHUB_OUTPUT GH_TOKEN
# Test/local overrides, never set by action.yml:
#   SOROSENTINEL_SCAN_BIN          use this binary instead of downloading one
#   SOROSENTINEL_RELEASE_BASE_URL  mirror to download from (file:// works)
set -euo pipefail

ACTION_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="${GITHUB_WORKSPACE:-$(pwd)}"
VERSION="${INPUT_VERSION:-v0.1.0}"
PATTERNS="${INPUT_PATHS:-target/wasm32*/release/*.wasm}"
SARIF_FILE="${INPUT_SARIF_FILE:-sorosentinel-scan.sarif}"
TARGET_INPUT="${INPUT_TARGET:-}"
KNOWN_BAD_INPUT="${INPUT_KNOWN_BAD_HASHES:-}"
SCAN_REPO="${INPUT_SCAN_REPOSITORY:-SoroSentinel/Sorosentinel-scan}"

# Scan's own module cap (crates/scan-core/src/limits.rs, MAX_MODULE_BYTES). A
# larger file is unanalyzable by definition; the CLI would reject it anyway.
MAX_MODULE_BYTES=1048576
# A bound on how much work one workflow step may take, and on SARIF size.
MAX_FILES=500
SCAN_TIMEOUT_SECONDS=30

log() { printf '%s\n' "$*"; }
die() { printf '::error::%s\n' "$*" >&2; exit 1; }
usage_error() { printf '%s\n' "$*" >&2; exit 2; }

TMP_BASE="${RUNNER_TEMP:-}"
if [ -n "$TMP_BASE" ]; then
  WORK="$TMP_BASE/sorosentinel-scan-$$"
  CLEAN_PARENT=""
else
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/sorosentinel-scan.XXXXXX")"
  CLEAN_PARENT="$WORK"
fi
mkdir -p "$WORK"
cleanup() {
  if [ -n "$CLEAN_PARENT" ]; then rm -rf "$CLEAN_PARENT"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT
umask 077

# ---- inputs -------------------------------------------------------------
# A tag, not "latest": an action must run the release it names.
case "$VERSION" in
  v[0-9]*) ;;
  *) usage_error "version must be a release tag starting with v (for example v0.1.0), got: $VERSION" ;;
esac
printf '%s' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.]+)?$' \
  || usage_error "version must be a release tag like v0.1.0, got: $VERSION"
printf '%s' "$SCAN_REPO" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' \
  || usage_error "scan-repository must be owner/name, got: $SCAN_REPO"

[ -d "$WORKSPACE" ] || usage_error "workspace is not a directory: $WORKSPACE"
case "$SARIF_FILE" in
  /*) usage_error "sarif-file must be relative to the workspace, got: $SARIF_FILE" ;;
  *..*) usage_error "sarif-file must not contain '..', got: $SARIF_FILE" ;;
esac
[ -n "$PATTERNS" ] || usage_error "paths must not be empty"

KNOWN_BAD=""
if [ -n "$KNOWN_BAD_INPUT" ]; then
  case "$KNOWN_BAD_INPUT" in
    *://*) usage_error "known-bad-hashes must be a local file, not a URL: $KNOWN_BAD_INPUT" ;;
    *"
"*) usage_error "known-bad-hashes must not contain a newline" ;;
  esac
  case "$KNOWN_BAD_INPUT" in
    /*) KNOWN_BAD="$KNOWN_BAD_INPUT" ;;
    *) KNOWN_BAD="$WORKSPACE/$KNOWN_BAD_INPUT" ;;
  esac
  [ -f "$KNOWN_BAD" ] || die "known-bad-hashes file not found: $KNOWN_BAD"
  [ -r "$KNOWN_BAD" ] || die "known-bad-hashes file is not readable: $KNOWN_BAD"
fi

# ---- scan binary --------------------------------------------------------
resolve_target() {
  if [ -n "$TARGET_INPUT" ]; then
    printf '%s' "$TARGET_INPUT"
    return 0
  fi
  os="$(uname -s)"
  arch="$(uname -m)"
  if [ "$os" = "Linux" ] && [ "$arch" = "x86_64" ]; then
    printf 'x86_64-unknown-linux-gnu'
  elif [ "$os" = "Darwin" ] && [ "$arch" = "arm64" ]; then
    printf 'aarch64-apple-darwin'
  else
    return 1
  fi
}

if [ -n "${SOROSENTINEL_SCAN_BIN:-}" ]; then
  SCAN_BIN="$SOROSENTINEL_SCAN_BIN"
  [ -x "$SCAN_BIN" ] || die "SOROSENTINEL_SCAN_BIN is not executable: $SCAN_BIN"
  log "::warning::SOROSENTINEL_SCAN_BIN is set: skipping the release download, checksum and attestation checks (test and local use only)"
else
  TARGET="$(resolve_target)" || die "no prebuilt release archive for $(uname -s)/$(uname -m); set the target input to one of: x86_64-unknown-linux-gnu, aarch64-apple-darwin (or build from source)"
  case "$TARGET" in
    x86_64-unknown-linux-gnu|aarch64-apple-darwin) ;;
    *) usage_error "target must be one of x86_64-unknown-linux-gnu, aarch64-apple-darwin, got: $TARGET" ;;
  esac
  ASSET="sorosentinel-scan_${VERSION}_${TARGET}.tar.gz"
  BASE_URL="${SOROSENTINEL_RELEASE_BASE_URL:-https://github.com/${SCAN_REPO}/releases/download/${VERSION}}"

  command -v curl >/dev/null 2>&1 || die "curl is required to download the release archive"
  command -v tar >/dev/null 2>&1 || die "tar is required to unpack the release archive"
  command -v gh >/dev/null 2>&1 || die "the gh CLI is required to verify the build provenance attestation (it is preinstalled on GitHub-hosted runners)"
  [ -n "${GH_TOKEN:-}" ] || die "GH_TOKEN is required for the attestation check; action.yml sets it from github.token"

  log "download asset=$ASSET version=$VERSION repository=$SCAN_REPO"
  curl -fsSL --retry 3 --retry-connrefused --connect-timeout 10 --max-time 180 \
    -o "$WORK/$ASSET" "$BASE_URL/$ASSET" \
    || die "could not download $ASSET from $BASE_URL (check version and target)"
  curl -fsSL --retry 3 --retry-connrefused --connect-timeout 10 --max-time 60 \
    -o "$WORK/SHA256SUMS" "$BASE_URL/SHA256SUMS" \
    || die "could not download SHA256SUMS for $VERSION (a release without checksums is not usable)"

  EXPECTED="$(awk -v name="$ASSET" 'length($1) == 64 && $2 == name { print; exit }' "$WORK/SHA256SUMS")"
  [ -n "$EXPECTED" ] || die "SHA256SUMS has no entry for $ASSET; refusing an unverified download"
  printf '%s\n' "$EXPECTED" > "$WORK/expected"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$WORK" && sha256sum --check expected) >/dev/null 2>&1 \
      || die "checksum mismatch for $ASSET ($(printf '%s' "$EXPECTED" | awk '{print $1}')); refusing to run it"
  else
    (cd "$WORK" && shasum -a 256 --check expected) >/dev/null 2>&1 \
      || die "checksum mismatch for $ASSET ($(printf '%s' "$EXPECTED" | awk '{print $1}')); refusing to run it"
  fi

  if ! gh attestation verify "$WORK/$ASSET" --repo "$SCAN_REPO" > "$WORK/attestation.log" 2>&1; then
    sed 's/^/  /' "$WORK/attestation.log" >&2 || true
    die "build provenance attestation verification failed for $ASSET (repository $SCAN_REPO); refusing to run it"
  fi

  mkdir -p "$WORK/unpack"
  tar -xzf "$WORK/$ASSET" -C "$WORK/unpack"
  SCAN_BIN="$WORK/unpack/${ASSET%.tar.gz}/sorosentinel-scan"
  if [ ! -f "$SCAN_BIN" ] || [ ! -x "$SCAN_BIN" ]; then
    die "archive layout unexpected: no executable ${ASSET%.tar.gz}/sorosentinel-scan inside $ASSET"
  fi

  log "verified asset=$ASSET sha256=$(printf '%s' "$EXPECTED" | awk '{print $1}') attestation=ok"
fi

# ---- collect modules ----------------------------------------------------
command -v node >/dev/null 2>&1 || die "node is required to expand paths and build SARIF (it is preinstalled on GitHub-hosted runners)"

# A glob failure (bad pattern, symlink out of the workspace) must not look like
# an empty match, so its status is checked rather than left to a pipeline.
if ! MATCHES="$(node "$ACTION_DIR/glob.mjs" --root "$WORKSPACE" --patterns "$PATTERNS" 2> "$WORK/glob.err")"; then
  sed 's/^/  /' "$WORK/glob.err" >&2 || true
  usage_error "paths input rejected (see above): $PATTERNS"
fi
if [ -s "$WORK/glob.err" ]; then sed 's/^/  /' "$WORK/glob.err" >&2 || true; fi

FILES=()
while IFS= read -r line; do
  if [ -n "$line" ]; then FILES+=("$line"); fi
done <<< "$MATCHES"
FILE_COUNT=${#FILES[@]}

if [ "$FILE_COUNT" -eq 0 ]; then
  die "no WASM files matched paths=\"$PATTERNS\" under $WORKSPACE; hint: build the contract first (stellar contract build writes target/wasm32*/release/*.wasm) or set the paths input"
fi
if [ "$FILE_COUNT" -gt "$MAX_FILES" ]; then
  die "paths=\"$PATTERNS\" matched $FILE_COUNT WASM files, more than the $MAX_FILES-file bound; narrow the paths input"
fi
log "matched files=$FILE_COUNT"

# ---- scan ---------------------------------------------------------------
RESULTS_DIR="$WORK/results"
mkdir -p "$RESULTS_DIR"
INDEX=0
UNANALYZABLE=0

# Runs the scanner with a wall-clock bound when the host has timeout(1); the
# scan itself reads only the local file and holds no network socket.
run_scan() {
  if command -v timeout >/dev/null 2>&1; then
    timeout "$SCAN_TIMEOUT_SECONDS" "$SCAN_BIN" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout "$SCAN_TIMEOUT_SECONDS" "$SCAN_BIN" "$@"
  else
    "$SCAN_BIN" "$@"
  fi
}

for rel in "${FILES[@]}"; do
  INDEX=$((INDEX + 1))
  id="$(printf '%04d' "$INDEX")"
  printf '%s' "$rel" > "$RESULTS_DIR/$id.path"
  absolute="$WORKSPACE/$rel"
  size="$(wc -c < "$absolute" | tr -d ' ')"
  if [ "$size" -gt "$MAX_MODULE_BYTES" ]; then
    printf 'too_large' > "$RESULTS_DIR/$id.error"
    printf '%s' "$size" > "$RESULTS_DIR/$id.size"
    UNANALYZABLE=$((UNANALYZABLE + 1))
    log "::warning::$rel is $size bytes, over the $MAX_MODULE_BYTES-byte module cap: reporting unanalyzable (too_large)"
    continue
  fi

  set +e
  if [ -n "$KNOWN_BAD" ]; then
    stdout="$(run_scan --known-bad-hashes "$KNOWN_BAD" "$absolute" 2>"$RESULTS_DIR/$id.stderr")"
  else
    stdout="$(run_scan "$absolute" 2>"$RESULTS_DIR/$id.stderr")"
  fi
  status=$?
  set -e

  if [ "$status" -eq 0 ]; then
    printf '%s' "$stdout" > "$RESULTS_DIR/$id.report.json"
    continue
  fi

  if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
    printf 'timeout' > "$RESULTS_DIR/$id.error"
  else
    # scan-cli prints {"error":"<code>"} on stderr and exits 1. The last
    # parseable JSON line wins; anything else is an unclassified failure.
    code="$(node -e '
      const fs = require("node:fs");
      let text = "";
      try { text = fs.readFileSync(process.argv[1], "utf8"); } catch {}
      let code = "";
      for (const line of text.trim().split("\n").reverse()) {
        try {
          const doc = JSON.parse(line);
          if (doc && typeof doc.error === "string") { code = doc.error; break; }
        } catch {}
      }
      process.stdout.write(/^[a-z0-9_]{1,64}$/.test(code) ? code : "scan_failed");
    ' "$RESULTS_DIR/$id.stderr")"
    printf '%s' "$code" > "$RESULTS_DIR/$id.error"
  fi
  UNANALYZABLE=$((UNANALYZABLE + 1))
  log "::warning::$rel could not be analysed ($(cat "$RESULTS_DIR/$id.error")): reporting unanalyzable"
done

SARIF_PATH="$WORKSPACE/$SARIF_FILE"
node "$ACTION_DIR/sarif.mjs" \
  --results "$RESULTS_DIR" \
  --out "$SARIF_PATH" \
  --tool-version "$VERSION" \
  --cap-bytes "$MAX_MODULE_BYTES" > "$WORK/sarif.log"
cat "$WORK/sarif.log"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    printf 'sarif-file=%s\n' "$SARIF_PATH"
    printf 'files-scanned=%s\n' "$FILE_COUNT"
    printf 'unanalyzable=%s\n' "$UNANALYZABLE"
  } >> "$GITHUB_OUTPUT"
fi

log "scanned files=$FILE_COUNT sarif=$SARIF_PATH unanalyzable=$UNANALYZABLE"
