/**
 * Ed25519 key material and the `Signer` abstraction.
 *
 * Signing is expressed as an async interface rather than a raw key so that the
 * layers above never assume the private key is a local byte array. A production
 * agent will often hold its identity in a KMS, an HSM, a browser
 * `CryptoKey`, or a remote signing service; all of those satisfy `Signer`
 * without any change to the delegation, discovery, or attestation layers.
 */

import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';

import { AddError } from './errors.js';
import { decodeMultibase, encodeMultibase } from './bytes.js';
import { ED25519_PUBLIC_KEY_LENGTH, publicKeyToDidKey, type DidKey } from './did.js';

// @noble/ed25519 v3 ships without a bundled hash so that consumers control the
// dependency; wire it once at module load.
ed25519.hashes.sha512 = sha512;

export const ED25519_SECRET_KEY_LENGTH = 32;
export const ED25519_SIGNATURE_LENGTH = 64;

/** A raw Ed25519 keypair. `secretKey` is the 32-byte seed. */
export interface KeyPair {
  readonly did: DidKey;
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

/**
 * Anything that can produce Ed25519 signatures for a known DID.
 *
 * Implement this to back an ADD agent with a KMS or hardware key.
 */
export interface Signer {
  /** The DID whose public key verifies signatures from this signer. */
  readonly did: DidKey;
  /** Signs `message`, returning a 64-byte Ed25519 signature. */
  sign(message: Uint8Array): Promise<Uint8Array>;
}

/** Generates a fresh Ed25519 identity from the platform CSPRNG. */
export function generateKeyPair(): KeyPair {
  const { secretKey, publicKey } = ed25519.keygen();
  return {
    did: publicKeyToDidKey(publicKey),
    publicKey,
    secretKey,
  };
}

/** Reconstructs a keypair from a stored 32-byte secret seed. */
export function keyPairFromSecretKey(secretKey: Uint8Array): KeyPair {
  if (secretKey.length !== ED25519_SECRET_KEY_LENGTH) {
    throw new AddError(
      'KEY_INVALID',
      `Ed25519 secret key must be ${ED25519_SECRET_KEY_LENGTH} bytes, got ${secretKey.length}`,
      { length: secretKey.length },
    );
  }
  const publicKey = ed25519.getPublicKey(secretKey);
  return { did: publicKeyToDidKey(publicKey), publicKey, secretKey };
}

/** Serializes a secret key as multibase text, for config files and key stores. */
export function exportSecretKey(keyPair: KeyPair): string {
  return encodeMultibase(keyPair.secretKey, 'u');
}

/** Inverse of {@link exportSecretKey}. */
export function importSecretKey(encoded: string): KeyPair {
  return keyPairFromSecretKey(decodeMultibase(encoded));
}

/** Wraps a local keypair as a {@link Signer}. */
export function createSigner(keyPair: KeyPair): Signer {
  return {
    did: keyPair.did,
    async sign(message: Uint8Array): Promise<Uint8Array> {
      return ed25519.sign(message, keyPair.secretKey);
    },
  };
}

/** Convenience: a brand-new identity and its signer in one call. */
export function generateSigner(): { keyPair: KeyPair; signer: Signer } {
  const keyPair = generateKeyPair();
  return { keyPair, signer: createSigner(keyPair) };
}

/**
 * Verifies a raw Ed25519 signature.
 *
 * Returns `false` for malformed input rather than throwing: signature checks run
 * on attacker-controlled bytes, and a thrown exception on the hot path is a
 * denial-of-service lever.
 */
export function verifySignature(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  if (
    signature.length !== ED25519_SIGNATURE_LENGTH ||
    publicKey.length !== ED25519_PUBLIC_KEY_LENGTH
  ) {
    return false;
  }
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
