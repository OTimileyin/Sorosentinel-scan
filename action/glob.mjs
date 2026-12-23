// Expands the action's `paths` input into workspace-relative WASM candidates.
//
// Node's stdlib has no pathname expansion on every runner versions we support,
// and shell expansion (`compgen -G`) differs between the runner's bash 5 and
// macOS's bash 3.2, so this is done once, here, with one rule set:
//   * patterns are newline- or comma-separated, relative to --root;
//   * `*` and `?` match within one segment and never a leading dot;
//   * `**` as a whole segment matches zero or more segments, so
//     `target/**/*.wasm` also matches `target/a.wasm`;
//   * `..` segments, absolute patterns, control characters and newlines in a
//     path are rejected rather than normalised;
//   * symlinks are followed only when they resolve inside --root.
//
// Prints one relative path per line, sorted, and nothing when nothing matches.
// Exit codes: 0 ok, 2 invalid pattern or path (hostile input), 3 pattern depth.
//
// `paths` is hostile input: it reaches this file from a pull request's
// workflow configuration, so every failure is loud and no path is guessed.

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const args = process.argv.slice(2);
const options = { root: null, patterns: null, maxDepth: 16 };
for (let i = 0; i < args.length; i += 1) {
  const flag = args[i];
  const value = args[i + 1];
  if (flag === '--root') {
    options.root = value;
    i += 1;
  } else if (flag === '--patterns') {
    options.patterns = value;
    i += 1;
  } else if (flag === '--max-depth') {
    options.maxDepth = Number(value);
    i += 1;
  } else {
    fail(2, `glob: unknown argument: ${flag}`);
  }
}

function fail(code, message) {
  process.stderr.write(`${message}\n`);
  process.exit(code);
}

if (!options.root || options.patterns === null) {
  fail(2, 'glob: usage: glob.mjs --root <dir> --patterns <patterns>');
}
if (!Number.isInteger(options.maxDepth) || options.maxDepth < 1) {
  fail(2, 'glob: --max-depth must be a positive integer');
}

const root = path.resolve(options.root);
if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
  fail(2, `glob: --root is not a directory: ${root}`);
}

// Strip C0/C1 controls, the bidi formatting characters, and line separators.
// A filename carrying those must never reach a log or a SARIF URI as-is.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/;
const MAX_SEGMENTS = 32;

function splitPattern(pattern) {
  if (pattern.length > 512) fail(2, `glob: pattern longer than 512 characters: ${pattern}`);
  if (UNSAFE.test(pattern)) fail(2, 'glob: pattern contains control or bidi characters');
  if (path.isAbsolute(pattern) || /^[A-Za-z]:[\\/]/.test(pattern)) {
    fail(2, `glob: pattern must be relative to the workspace: ${pattern}`);
  }
  const segments = pattern.split('/').filter((s) => s.length > 0 && s !== '.');
  if (segments.length === 0) fail(2, `glob: empty pattern: ${pattern}`);
  if (segments.length > MAX_SEGMENTS) fail(2, `glob: pattern has too many segments: ${pattern}`);
  if (segments.includes('..')) fail(2, `glob: pattern must not contain "..": ${pattern}`);
  return segments;
}

function segmentRegExp(segment) {
  if (!segment.includes('*') && !segment.includes('?')) return null;
  let source = '^';
  for (const ch of segment) {
    if (ch === '*') source += '[^/]*';
    else if (ch === '?') source += '[^/]';
    else source += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`${source}$`);
}

function matches(segment, name) {
  const re = segmentRegExp(segment);
  if (re === null) return segment === name;
  // As in shell pathname expansion: a leading dot is only matched explicitly.
  if (name.startsWith('.') && !segment.startsWith('.')) return false;
  return re.test(name);
}

function listDir(dir) {
  try {
    return fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    // A directory we cannot read contributes no matches; it is not silently
    // skipped as an analysed file, because it was never a candidate.
    return [];
  }
}

function isInsideRoot(absolute) {
  try {
    const realRoot = fs.realpathSync(root);
    const real = fs.realpathSync(absolute);
    return real === realRoot || real.startsWith(`${realRoot}${path.sep}`);
  } catch {
    return false;
  }
}

const found = new Set();

function walk(dir, segments, index, depth) {
  if (depth > options.maxDepth) fail(3, `glob: directory nesting deeper than ${options.maxDepth}`);
  if (index === segments.length) {
    if (isInsideRoot(dir) && fs.statSync(dir).isFile()) {
      found.add(path.relative(root, dir).split(path.sep).join('/'));
    }
    return;
  }
  const segment = segments[index];
  if (segment === '**') {
    walk(dir, segments, index + 1, depth);
    for (const entry of listDir(dir)) {
      if (!entry.isDirectory()) continue;
      if (entry.name.startsWith('.')) continue;
      walk(path.join(dir, entry.name), segments, index, depth + 1);
    }
    return;
  }
  for (const entry of listDir(dir)) {
    const candidate = path.join(dir, entry.name);
    if (!matches(segment, entry.name)) continue;
    if (entry.isSymbolicLink()) {
      if (!isInsideRoot(candidate)) {
        fail(2, `glob: pattern matched a symlink that resolves outside the workspace: ${path.relative(root, candidate)}`);
      }
      if (index + 1 === segments.length) {
        if (fs.statSync(candidate).isFile()) {
          found.add(path.relative(root, candidate).split(path.sep).join('/'));
        }
        continue;
      }
      if (fs.statSync(candidate).isDirectory()) {
        walk(candidate, segments, index + 1, depth + 1);
      }
      continue;
    }
    if (index + 1 === segments.length) {
      if (entry.isFile()) {
        found.add(path.relative(root, candidate).split(path.sep).join('/'));
      }
      continue;
    }
    if (entry.isDirectory()) walk(candidate, segments, index + 1, depth + 1);
  }
}

const patterns = options.patterns
  .split(/[\n,]/)
  .map((s) => s.trim())
  .filter((s) => s.length > 0);
if (patterns.length === 0) fail(2, 'glob: no patterns given');

for (const pattern of patterns) {
  const segments = splitPattern(pattern);
  walk(root, segments, 0, 0);
}

for (const file of [...found].sort()) process.stdout.write(`${file}\n`);
