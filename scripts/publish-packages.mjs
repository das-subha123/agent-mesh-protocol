/**
 * Ordered local publish.
 *
 *   node scripts/publish-packages.mjs --dry-run    # rehearse
 *   node scripts/publish-packages.mjs              # publish for real
 *
 * Prefer the tag-triggered CI release (`git tag v0.1.0 && git push --tags`),
 * which runs the whole suite first and attaches provenance. This exists for the
 * case where you need to publish from a laptop — including the very first
 * publish of each package, which CI cannot do because a trusted publisher can
 * only be configured on a package that already exists.
 *
 * Order matters. npm does not check that a dependency exists at publish time,
 * so publishing alphabetically would happily push @add-mesh/delegation before
 * the @add-mesh/core it depends on — leaving a window where anyone installing
 * it gets an unresolvable tree.
 *
 * Two-factor authentication
 * -------------------------
 * npm refuses to publish at all from an account without 2FA. With 2FA set to
 * "authorization only" no code is needed here; set to "authorization and
 * writes", every upload wants one. Both are supported: we publish without a
 * code first and only ask for one if the registry demands it.
 *
 * Asking on demand also covers a rough edge — the registry sometimes rejects
 * with a bare 403 instead of the EOTP challenge npm watches for, so npm itself
 * never prompts and the publish simply fails.
 *
 * A TOTP code lasts ~30 seconds and seven packages take longer than that, so a
 * single code cannot cover the run. Each code is reused until the registry
 * refuses it, and only then is a fresh one requested.
 */

import { spawn, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline/promises';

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

// Only npm needs a shell on Windows (it is npm.cmd). Running node through a
// shell breaks, because its path contains a space: C:\Program Files\nodejs.
const shellFor = (command) => process.platform === 'win32' && command === 'npm';

/** Run a command to completion, inheriting the terminal. */
function runSimple(command, args) {
  const result = spawnSync(command, args, {
    cwd: ROOT,
    shell: shellFor(command),
    stdio: 'inherit',
  });
  return result.status ?? 1;
}

/**
 * Run a command, forwarding its output to the terminal as it arrives while
 * also keeping a copy.
 *
 * Both halves matter. The copy is what lets us tell an expired one-time
 * password apart from a genuine failure — worth distinguishing, because
 * retrying the first is routine and retrying the second would be reckless.
 * The live forwarding matters because a security key sends npm through a
 * browser, and it prints a URL and then waits: buffered until exit, that
 * prompt would never appear and the run would look like a hang.
 *
 * stdin stays inherited throughout, so any prompt npm raises still reaches
 * the keyboard.
 */
function run(command, args) {
  return new Promise((resolve) => {
    const child = spawn(command, args, {
      cwd: ROOT,
      shell: shellFor(command),
      stdio: ['inherit', 'pipe', 'pipe'],
    });

    let output = '';
    for (const [stream, sink] of [
      [child.stdout, process.stdout],
      [child.stderr, process.stderr],
    ]) {
      stream.setEncoding('utf8');
      stream.on('data', (chunk) => {
        output += chunk;
        sink.write(chunk);
      });
    }

    child.on('error', (error) => resolve({ status: 1, output: `${output}${error.message}` }));
    child.on('close', (code) => resolve({ status: code ?? 1, output }));
  });
}

function fail(message) {
  console.error(`\n✗ ${message}`);
  process.exit(1);
}

/** True when the registry rejected the request for want of a valid 2FA code. */
function needsOneTimePassword(output) {
  return (
    /\bEOTP\b/.test(output) ||
    /one-time pass/i.test(output) ||
    /otp/i.test(output) ||
    /two-factor/i.test(output)
  );
}

/**
 * Opened and closed around each question rather than held for the whole run,
 * so that stdin is never contended between this process and a child npm.
 */
async function askForOneTimePassword(packageName) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    for (;;) {
      const answer = (
        await rl.question(
          `\n  authenticator code for ${packageName}` +
            `\n  (blank to stop — if your 2FA is a security key rather than an app,` +
            `\n   there is no code to type and npm must do this through a browser): `,
        )
      ).trim();
      if (/^\d{6,8}$/.test(answer)) return answer;
      if (answer === '') fail('No code entered. Nothing further was published.');
      console.log('  expected the 6-digit code from your authenticator app');
    }
  } finally {
    rl.close();
  }
}

console.log(dryRun ? 'Rehearsing publish (nothing will be sent)\n' : 'Publishing to npm\n');

// Versions must agree before anything is sent; a publish cannot be undone.
if (runSimple(process.execPath, ['scripts/check-release.mjs']) !== 0) {
  fail('release check failed; nothing was published');
}
console.log('');

// Carried between packages: a code stays valid for a short window, so the
// second and third packages usually ride along on the first one's code. Null
// means we have not been asked for one — the case when 2FA is authorization
// only, where asking would be pointless.
let otp = null;
const published = [];

for (const dir of ORDER) {
  const name = JSON.parse(readFileSync(join(ROOT, dir, 'package.json'), 'utf8')).name;
  console.log(`— ${name}`);

  // Three attempts at most: as we are, then with a fresh code, then with one
  // more in case that code aged out during the rebuild. Anything beyond that
  // is a real failure and should stop the run rather than keep hammering.
  for (let attempt = 1; ; attempt++) {
    const args = ['publish', '--workspace', dir, '--access', 'public'];
    if (dryRun) args.push('--dry-run');
    else if (otp) args.push(`--otp=${otp}`);

    const { status, output } = await run('npm', args);
    if (status === 0) break;

    if (/EPUBLISHCONFLICT|cannot publish over/i.test(output)) {
      fail(
        `${name}@0.1.0 is already on the registry.\n` +
          `  Published so far this run: ${published.join(', ') || 'none'}\n` +
          `  A published version cannot be replaced. Move to the next version instead.`,
      );
    }

    if (!dryRun && attempt < 3 && needsOneTimePassword(output)) {
      if (otp) console.log('\n  that code was not accepted — it has probably expired');
      otp = await askForOneTimePassword(name);
      continue;
    }

    fail(
      `publishing ${name} failed.\n` +
        `  Published so far this run: ${published.join(', ') || 'none'}\n` +
        `  Fix the cause and re-run. Packages already on the registry will have to\n` +
        `  be removed from ORDER by hand, so check what landed before re-running.`,
    );
  }

  published.push(name);
  console.log('');
}

console.log(
  dryRun
    ? 'Rehearsal complete. Remove --dry-run to publish.'
    : `Published ${published.length} packages: ${published.join(', ')}`,
);
