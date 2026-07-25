/**
 * Portable test runner.
 *
 * Exists for two reasons, both of which are ways CI can lie:
 *
 *  1. `node --test` only accepts glob patterns from Node 22. On Node 20 a
 *     quoted glob is treated as a literal path, matches nothing, and the
 *     runner exits 0 — a green build that ran no tests.
 *  2. Even on Node 22, a glob that matches nothing exits 0. If the build
 *     output path ever moves, CI stays green while testing nothing.
 *
 * So this walks the tree itself, passes explicit file paths, and fails loudly
 * when the discovered count is below what we expect to exist.
 */

import { spawnSync } from 'node:child_process';
import { readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { dirname } from 'node:path';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

/** Smallest number of test files that must exist for the run to be meaningful. */
const MINIMUM_TEST_FILES = 4;

function collect(directory, matches = []) {
  let entries;
  try {
    entries = readdirSync(directory, { withFileTypes: true });
  } catch {
    return matches;
  }

  for (const entry of entries) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules') continue;
      collect(path, matches);
    } else if (entry.name.endsWith('.test.js')) {
      matches.push(path);
    }
  }
  return matches;
}

const packagesDir = join(ROOT, 'packages');
const testFiles = [];

for (const entry of readdirSync(packagesDir, { withFileTypes: true })) {
  if (!entry.isDirectory()) continue;
  const distTest = join(packagesDir, entry.name, 'dist', 'test');
  try {
    if (statSync(distTest).isDirectory()) collect(distTest, testFiles);
  } catch {
    // A package with no tests is fine; the floor check below catches a build
    // that produced nothing at all.
  }
}

testFiles.sort();

if (testFiles.length < MINIMUM_TEST_FILES) {
  console.error(
    `\nRefusing to report success: found ${testFiles.length} test file(s), expected at least ${MINIMUM_TEST_FILES}.\n` +
      `Has the build run, or did the output path change?\n`,
  );
  process.exit(1);
}

console.log(`Running ${testFiles.length} test files:`);
for (const file of testFiles) console.log(`  ${relative(ROOT, file).split('\\').join('/')}`);
console.log('');

const result = spawnSync(process.execPath, ['--test', ...testFiles], {
  stdio: 'inherit',
  cwd: ROOT,
});

process.exit(result.status ?? 1);
