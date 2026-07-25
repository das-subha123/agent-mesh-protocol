/**
 * On-disk agent identity.
 *
 * A CLI that writes an Ed25519 secret key into a project directory is a
 * footgun, so this module is deliberately opinionated: the key file is created
 * with owner-only permissions, the directory is added to `.gitignore` on
 * creation, and the secret is never written to stdout unless explicitly asked
 * for. ADD identities cannot be revoked (ADD-CORE-00 §9.3), so a leaked
 * development key is a permanent one.
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';

import {
  AddError,
  exportSecretKey,
  generateKeyPair,
  importSecretKey,
  type KeyPair,
} from '@agentmesh/core';

/** Directory, relative to a project root, holding local agent state. */
export const STATE_DIR = '.agentmesh';

/** File within {@link STATE_DIR} holding the identity. */
export const IDENTITY_FILE = 'identity.json';

export interface StoredIdentity {
  readonly did: string;
  /** Multibase-encoded Ed25519 secret seed. */
  readonly secretKey: string;
  readonly createdAt: string;
}

export function stateDir(root: string): string {
  return join(root, STATE_DIR);
}

export function identityPath(root: string): string {
  return join(stateDir(root), IDENTITY_FILE);
}

export function identityExists(root: string): boolean {
  return existsSync(identityPath(root));
}

/**
 * Writes an identity to disk.
 *
 * `createdAt` is supplied by the caller rather than read from the clock so the
 * output is reproducible under test.
 */
export function saveIdentity(root: string, keyPair: KeyPair, createdAt: string): StoredIdentity {
  const directory = stateDir(root);
  mkdirSync(directory, { recursive: true });

  const identity: StoredIdentity = {
    did: keyPair.did,
    secretKey: exportSecretKey(keyPair),
    createdAt,
  };

  const path = identityPath(root);
  writeFileSync(path, `${JSON.stringify(identity, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });

  // Windows ignores POSIX modes, but calling it costs nothing and protects the
  // case where the same project is checked out on a POSIX host.
  try {
    chmodSync(path, 0o600);
  } catch {
    // Best effort: an unsupported platform must not fail identity creation.
  }

  ensureIgnored(root);
  return identity;
}

/** Loads the identity from disk, or throws with an actionable message. */
export function loadIdentity(root: string): { identity: StoredIdentity; keyPair: KeyPair } {
  const path = identityPath(root);
  if (!existsSync(path)) {
    throw new AddError(
      'CLI_NO_IDENTITY',
      `no agent identity at ${path}. Run "agent-mesh init" to create one.`,
      { path },
    );
  }

  let identity: StoredIdentity;
  try {
    identity = JSON.parse(readFileSync(path, 'utf8')) as StoredIdentity;
  } catch (cause) {
    throw new AddError('CLI_IDENTITY_MALFORMED', `${path} is not valid JSON`, {
      cause: cause instanceof Error ? cause.message : String(cause),
    });
  }

  if (typeof identity?.secretKey !== 'string') {
    throw new AddError('CLI_IDENTITY_MALFORMED', `${path} has no "secretKey"`);
  }

  const keyPair = importSecretKey(identity.secretKey);

  // A mismatch means the file was hand-edited or the DID was copied from
  // elsewhere; signing with it would produce envelopes nobody can attribute.
  if (identity.did !== undefined && identity.did !== keyPair.did) {
    throw new AddError(
      'CLI_IDENTITY_MALFORMED',
      `${path}: stored did does not match its secret key`,
      { stored: identity.did, derived: keyPair.did },
    );
  }

  return { identity, keyPair };
}

/** Creates a fresh identity, refusing to clobber an existing one. */
export function createIdentity(
  root: string,
  createdAt: string,
  options: { readonly force?: boolean } = {},
): { identity: StoredIdentity; keyPair: KeyPair } {
  if (identityExists(root) && options.force !== true) {
    throw new AddError(
      'CLI_IDENTITY_EXISTS',
      `an identity already exists at ${identityPath(root)}. Pass --force to replace it (the old key becomes unrecoverable).`,
    );
  }
  const keyPair = generateKeyPair();
  return { identity: saveIdentity(root, keyPair, createdAt), keyPair };
}

/**
 * Ensures the state directory is git-ignored.
 *
 * Appends to an existing `.gitignore` rather than replacing it, and does
 * nothing if the entry is already present.
 */
export function ensureIgnored(root: string): 'added' | 'present' | 'created' {
  const gitignore = join(root, '.gitignore');
  const entry = `${STATE_DIR}/`;

  if (!existsSync(gitignore)) {
    writeFileSync(gitignore, `${entry}\n`, 'utf8');
    return 'created';
  }

  const contents = readFileSync(gitignore, 'utf8');
  const alreadyIgnored = contents
    .split(/\r?\n/)
    .some((line) => line.trim() === entry || line.trim() === STATE_DIR);
  if (alreadyIgnored) return 'present';

  const separator = contents.endsWith('\n') ? '' : '\n';
  writeFileSync(gitignore, `${contents}${separator}\n# ADD Protocol local identity — never commit\n${entry}\n`, 'utf8');
  return 'added';
}

/** Path of the well-known manifest inside a project, and its parent directory. */
export function manifestPath(root: string): string {
  return join(root, '.well-known', 'agent.json');
}

export function writeManifest(root: string, manifest: unknown): string {
  const path = manifestPath(root);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  return path;
}

/** Display path relative to the working directory, for tidy CLI output. */
export function displayPath(path: string): string {
  const rel = relative(process.cwd(), path);
  return rel.length === 0 || rel.startsWith('..') ? path : rel.split('\\').join('/');
}
