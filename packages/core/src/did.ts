/**
 * `did:key` identifiers for ADD agents.
 *
 * ADD identifies every agent by a W3C Decentralized Identifier. The reference
 * implementation supports the `did:key` method, which embeds the public key
 * directly in the identifier — no network resolution, no registry, no trusted
 * third party. An agent can therefore be verified entirely offline, which is
 * what makes the delegation layer usable at N=1.
 *
 * Other methods (`did:web`, `did:plc`, ...) are intentionally out of scope for
 * the core: they require a resolver, and the resolver belongs in a layer that
 * is allowed to touch the network.
 */

import { AddError } from './errors.js';
import { concatBytes, decodeBase58btc, encodeBase58btc } from './bytes.js';

/** Multicodec varint prefix for an Ed25519 public key (0xed as unsigned varint). */
const ED25519_MULTICODEC_PREFIX = new Uint8Array([0xed, 0x01]);

export const ED25519_PUBLIC_KEY_LENGTH = 32;

const DID_KEY_SCHEME = 'did:key:';

/** A `did:key` identifier, e.g. `did:key:z6Mk...`. */
export type DidKey = string;

/**
 * Encodes an Ed25519 public key as a `did:key` identifier.
 */
export function publicKeyToDidKey(publicKey: Uint8Array): DidKey {
  if (publicKey.length !== ED25519_PUBLIC_KEY_LENGTH) {
    throw new AddError(
      'KEY_INVALID',
      `Ed25519 public key must be ${ED25519_PUBLIC_KEY_LENGTH} bytes, got ${publicKey.length}`,
      { length: publicKey.length },
    );
  }
  const multicodec = concatBytes(ED25519_MULTICODEC_PREFIX, publicKey);
  return `${DID_KEY_SCHEME}z${encodeBase58btc(multicodec)}`;
}

/**
 * Recovers the Ed25519 public key embedded in a `did:key` identifier.
 *
 * Throws `DID_UNSUPPORTED_METHOD` for well-formed DIDs of another method, so
 * callers can distinguish "we don't speak that method yet" from "that string is
 * not a DID at all".
 */
export function didKeyToPublicKey(did: string): Uint8Array {
  if (typeof did !== 'string' || !did.startsWith('did:')) {
    throw new AddError('DID_MALFORMED', 'value is not a DID', { did: String(did) });
  }
  if (!did.startsWith(DID_KEY_SCHEME)) {
    const method = did.split(':')[1] ?? '';
    throw new AddError(
      'DID_UNSUPPORTED_METHOD',
      `ADD core resolves did:key only; got did:${method}`,
      { did, method },
    );
  }

  // Strip any fragment (`#key-1`) or path so verification-method URLs also work.
  const identifier = (did.slice(DID_KEY_SCHEME.length).split(/[#?/]/)[0] ?? '');
  if (identifier[0] !== 'z') {
    throw new AddError('DID_MALFORMED', "did:key must use base58btc multibase (prefix 'z')", {
      did,
    });
  }

  let multicodec: Uint8Array;
  try {
    multicodec = decodeBase58btc(identifier.slice(1));
  } catch (cause) {
    throw new AddError('DID_MALFORMED', 'did:key identifier is not valid base58btc', {
      did,
      cause: cause instanceof Error ? cause.message : String(cause),
    });
  }

  const prefix0 = ED25519_MULTICODEC_PREFIX[0] as number;
  const prefix1 = ED25519_MULTICODEC_PREFIX[1] as number;
  if (multicodec[0] !== prefix0 || multicodec[1] !== prefix1) {
    throw new AddError(
      'DID_UNSUPPORTED_METHOD',
      'did:key does not encode an Ed25519 public key; ADD requires Ed25519',
      { did },
    );
  }

  const publicKey = multicodec.slice(ED25519_MULTICODEC_PREFIX.length);
  if (publicKey.length !== ED25519_PUBLIC_KEY_LENGTH) {
    throw new AddError(
      'DID_MALFORMED',
      `did:key carries ${publicKey.length} key bytes, expected ${ED25519_PUBLIC_KEY_LENGTH}`,
      { did },
    );
  }
  return publicKey;
}

/** True when `value` is a syntactically valid Ed25519 `did:key`. */
export function isDidKey(value: unknown): value is DidKey {
  if (typeof value !== 'string') return false;
  try {
    didKeyToPublicKey(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * The verification method URL for a `did:key`, i.e. `<did>#<multibase-key>`.
 * Emitted in DID documents and referenced by signatures that name their key.
 */
export function didKeyVerificationMethod(did: DidKey): string {
  const identifier = did.slice(DID_KEY_SCHEME.length);
  return `${did}#${identifier}`;
}
