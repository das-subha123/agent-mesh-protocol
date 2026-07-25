/**
 * Ordered local publish.
 *
 *   node scripts/publish-packages.mjs --dry-run    # rehearse
 *   node scripts/publish-packages.mjs              # publish for real
 *
 * Prefer the tag-triggered CI release (`git tag v0.1.0 && git push --tags`),
 * which runs the whole suite first and attaches provenance. This exists for the
 * case where you need to publish from a laptop.
 *
 * Order matters. npm does not check that a dependency exists at publish time,
 * so publishing alphabetically would happily push @add-mesh/delegation before
 * the @add-mesh/core it depends on — leaving a window where anyone installing
 * it gets an unresolvable tree.
 */

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const dryRun = process.argv.includes('--dry-run');

/** Dependency order: nothing is published before what it depends on. */
const ORDER = [
  'packages/core',
  'packages/delegation',
  'packages/manifest',
  'packages/trust',
  'packages/adapters/langchain',
  'packages/adapters/server',
  'packages/cli',
];

function run(command, args, options = {}) {
  // Only npm needs a shell on Windows (it is npm.cmd). Running node through a
  // shell breaks, because its path contains a space: C:\Program Files\nodejs.
  const needsShell = process.platform === 'win32' && command === 'npm';
  const result = spawnSync(command, args, {
    stdio: 'inherit',
    cwd: ROOT,
    shell: needsShell,
    ...options,
  });
  if (result.status !== 0) {
    console.error(`\n✗ failed: ${command} ${args.join(' ')}`);
    process.exit(result.status ?? 1);
  }
}

console.log(dryRun ? 'Rehearsing publish (nothing will be sent)\n' : 'Publishing to npm\n');

// Versions must agree before anything is sent; a publish cannot be undone.
run(process.execPath, ['scripts/check-release.mjs']);
console.log('');

for (const dir of ORDER) {
  const name = JSON.parse(readFileSync(join(ROOT, dir, 'package.json'), 'utf8')).name;
  console.log(`— ${name}`);

  const args = ['publish', '--workspace', dir, '--access', 'public'];
  if (dryRun) args.push('--dry-run');
  run('npm', args);
  console.log('');
}

console.log(
  dryRun
    ? 'Rehearsal complete. Remove --dry-run to publish.'
    : `Published ${ORDER.length} packages.`,
);
