/**
 * Release consistency check.
 *
 *   node scripts/check-release.mjs            # versions agree with each other
 *   node scripts/check-release.mjs v0.1.0     # ...and with the tag being released
 *
 * Publishing is the one operation in this repository that cannot be undone: npm
 * and PyPI both refuse to re-publish a version, even after an unpublish. So the
 * things that would silently produce a wrong release are checked here, before
 * anything leaves CI:
 *
 *   1. Every package carries the same version.
 *   2. Every internal dependency names that same version, so a freshly
 *      published @add-mesh/delegation cannot depend on a @add-mesh/core that
 *      does not exist yet.
 *   3. The Python distribution agrees with the npm packages.
 *   4. All of the above match the git tag, when one is supplied.
 */

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

/** Finds every publishable package: has a package.json and is not private. */
function findPackages(directory, found = []) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name === 'node_modules' || entry.name === 'dist') continue;
    const path = join(directory, entry.name);
    const manifest = join(path, 'package.json');
    try {
      if (statSync(manifest).isFile()) {
        const pkg = JSON.parse(readFileSync(manifest, 'utf8'));
        if (pkg.private !== true) found.push({ path, pkg });
        continue; // A package directory is not searched for nested packages.
      }
    } catch {
      // No manifest here; keep descending.
    }
    findPackages(path, found);
  }
  return found;
}

const packages = findPackages(join(ROOT, 'packages'));
const problems = [];

if (packages.length === 0) {
  problems.push('found no publishable packages under packages/');
}

// --- 1. One version across every package ------------------------------------
const versions = new Map();
for (const { pkg } of packages) {
  if (!versions.has(pkg.version)) versions.set(pkg.version, []);
  versions.get(pkg.version).push(pkg.name);
}

if (versions.size > 1) {
  problems.push(
    'packages disagree on version:\n' +
      [...versions.entries()]
        .map(([version, names]) => `    ${version}  ${names.join(', ')}`)
        .join('\n'),
  );
}

const version = packages[0]?.pkg.version;

// --- 2. Internal dependencies pin that same version -------------------------
for (const { pkg } of packages) {
  for (const field of ['dependencies', 'peerDependencies']) {
    for (const [dep, range] of Object.entries(pkg[field] ?? {})) {
      if (!dep.startsWith('@add-mesh/')) continue;
      if (range !== version) {
        problems.push(
          `${pkg.name} ${field}["${dep}"] is "${range}", expected "${version}" — ` +
            'a published package must not depend on a version that does not exist',
        );
      }
    }
  }
}

// --- 3. The Python distribution agrees --------------------------------------
const pyproject = readFileSync(join(ROOT, 'python', 'pyproject.toml'), 'utf8');
const pyVersion = /^version\s*=\s*"([^"]+)"/m.exec(pyproject)?.[1];

if (pyVersion === undefined) {
  problems.push('could not read version from python/pyproject.toml');
} else if (pyVersion !== version) {
  problems.push(`python/pyproject.toml is ${pyVersion}, npm packages are ${version}`);
}

// --- 4. The tag agrees, when releasing --------------------------------------
const tag = process.argv[2];
if (tag !== undefined) {
  const tagVersion = tag.replace(/^v/, '');
  if (tagVersion !== version) {
    problems.push(
      `tag ${tag} does not match package version ${version} — ` +
        'tagging one version and publishing another is unrecoverable',
    );
  }
}

// --- Report -----------------------------------------------------------------
console.log(`Release check${tag ? ` for ${tag}` : ''}\n`);
for (const { pkg } of [...packages].sort((a, b) => a.pkg.name.localeCompare(b.pkg.name))) {
  console.log(`  ${pkg.version.padEnd(10)} ${pkg.name}`);
}
console.log(`  ${String(pyVersion ?? '?').padEnd(10)} add-mesh (PyPI)`);

if (problems.length > 0) {
  console.error(`\n${problems.length} problem(s):\n`);
  for (const problem of problems) console.error(`  - ${problem}`);
  console.error('');
  process.exit(1);
}

console.log(`\nAll ${packages.length + 1} distributions agree on ${version}.`);
