/**
 * Ordered local publish.
 *
 *   node scripts/publish-packages.mjs --dry-run    # rehearse
 *   node scripts/publish-packages.mjs              # publish for real
 *
 * Prefer the tag-triggered CI release (`git tag v0.1.0 && git push --tags`),
 * which runs the whole suite first and attaches provenance. This exists for the
 * case where you need to publish from a laptop — including the very first
 * publish of each package, which CI cannot do, because a trusted publisher can
 * only be configured on a package that already exists.
 *
 * Order matters. npm does not check that a dependency exists at publish time,
 * so publishing alphabetically would happily push @add-mesh/delegation before
 * the @add-mesh/core it depends on — leaving a window where anyone installing
 * it gets an unresolvable tree.
 *
 * Two-factor authentication
 * -------------------------
 * npm handles this itself, and the only thing required of us is to keep out of
 * the way: it must inherit a real terminal. Given one, it prompts for a code
 * from an authenticator app, or opens a browser to collect a security key tap,
 * and waits. Given a pipe, it decides it cannot ask, and fails with EOTP after
 * printing a URL nobody has time to open.
 *
 * So npm's streams are inherited here, never captured. It costs us the ability
 * to read back an error and explain it, which is a fair trade for an operation
 * that cannot complete without it.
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

function run(command, args) {
  // Only npm needs a shell on Windows (it is npm.cmd). Running node through a
  // shell breaks, because its path contains a space: C:\Program Files\nodejs.
  const needsShell = process.platform === 'win32' && command === 'npm';
  const result = spawnSync(command, args, {
    stdio: 'inherit',
    cwd: ROOT,
    shell: needsShell,
  });
  return result.status ?? 1;
}

console.log(dryRun ? 'Rehearsing publish (nothing will be sent)\n' : 'Publishing to npm\n');

// Versions must agree before anything is sent; a publish cannot be undone.
if (run(process.execPath, ['scripts/check-release.mjs']) !== 0) {
  console.error('\n✗ release check failed; nothing was published');
  process.exit(1);
}
console.log('');

const published = [];

for (const dir of ORDER) {
  const name = JSON.parse(readFileSync(join(ROOT, dir, 'package.json'), 'utf8')).name;
  console.log(`— ${name}`);

  const args = ['publish', '--workspace', dir, '--access', 'public'];
  if (dryRun) args.push('--dry-run');

  if (run('npm', args) !== 0) {
    // Stopping here rather than pressing on: the packages after this one
    // depend on it, and publishing them into a gap would be worse than
    // publishing nothing.
    console.error(`\n✗ publishing ${name} failed`);
    console.error(`  Published so far: ${published.join(', ') || 'none'}`);
    console.error(
      '  Anything listed above is on the registry for good and cannot be replaced.\n' +
        '  Before re-running, remove those entries from ORDER, or npm will refuse\n' +
        '  them with EPUBLISHCONFLICT and stop the run again at the first one.',
    );
    process.exit(1);
  }

  published.push(name);
  console.log('');
}

console.log(
  dryRun
    ? 'Rehearsal complete. Remove --dry-run to publish.'
    : `Published ${published.length} packages: ${published.join(', ')}`,
);
