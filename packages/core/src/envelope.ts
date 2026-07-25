/**
 * The ADD signed envelope — the single wire primitive every layer builds on.
 *
 * A delegation token, an agent manifest, and an attestation receipt are all the
 * same structure with a different `typ` and `payload`. Verifiers therefore need
 * exactly one signature-checking routine, and a new message type costs a
 * constant, not a new security review.
 *
 * ```json
 * {
 *   "add": "0.1",
 *   "typ": "add/delegation",
 *   "iss": "did:key:z6Mk...",
 *   "iat": 1750000000,
 *   "payload": { ... },
 *   "sig": "u3Fq..."
 * }
 * ```
 *
 * The signature covers the canonical (RFC 8785) form of every field except
 * `sig`, prefixed by a domain-separation tag. Without that tag an Ed25519
 * signature minted here could be replayed as a valid signature in an unrelated
 * protocol that happens to hash the same bytes.
 */

import { sha256 } from '@noble/hashes/sha2.js';

import { AddError } from './errors.js';
import { concatBytes, encodeMultibase, decodeMultibase, utf8ToBytes } from './bytes.js';
import { canonicalize, type JsonValue } from './jcs.js';
import { didKeyToPublicKey } from './did.js';
import { verifySignature, type Signer } from './keys.js';

/** Wire version of the envelope format. */
export const ADD_VERSION = '0.1';

/** Domain-separation tag mixed into every signing input. */
const DOMAIN_TAG = utf8ToBytes(`ADD/${ADD_VERSION}:envelope\n`);

/** Default tolerance for a peer's clock running ahead of ours. */
export const DEFAULT_CLOCK_SKEW_SECONDS = 60;

export interface UnsignedEnvelope<T extends JsonValue = JsonValue> {
  /** Protocol version. */
  readonly add: string;
  /** Payload type, e.g. `add/delegation`. */
  readonly typ: string;
  /** DID of the issuing agent. */
  readonly iss: string;
  /** Issuance time, seconds since the Unix epoch. */
  readonly iat: number;
  readonly payload: T;
}

export interface SignedEnvelope<T extends JsonValue = JsonValue> extends UnsignedEnvelope<T> {
  /** Multibase Ed25519 signature over the signing input. */
  readonly sig: string;
}

export interface SignEnvelopeOptions {
  /** Overrides the issuance timestamp; defaults to now. Seconds since epoch. */
  readonly iat?: number;
}

export interface VerifyEnvelopeOptions {
  /** Rejects the envelope unless `typ` matches. */
  readonly expectedType?: string;
  /** Rejects the envelope unless `iss` matches. */
  readonly expectedIssuer?: string;
  /** Rejects envelopes issued more than this many seconds ago. */
  readonly maxAgeSeconds?: number;
  /** Tolerance for a future `iat`. Defaults to {@link DEFAULT_CLOCK_SKEW_SECONDS}. */
  readonly clockSkewSeconds?: number;
  /** Current time in seconds since epoch; injectable for deterministic tests. */
  readonly now?: number;
}

/** Seconds since the Unix epoch, truncated to an integer. */
export function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/**
 * Computes the exact bytes an envelope's signature covers.
 *
 * Exported because higher layers (delegation chains, attestation receipts) need
 * to reference a token by the bytes that were actually signed, not by a
 * re-serialization that might differ.
 */
export function envelopeSigningInput<T extends JsonValue>(envelope: UnsignedEnvelope<T>): Uint8Array {
  const { add, typ, iss, iat, payload } = envelope;
  const canonical = canonicalize({ add, typ, iss, iat, payload } as unknown as JsonValue);
  return concatBytes(DOMAIN_TAG, utf8ToBytes(canonical));
}

/**
 * A stable content identifier for a signed envelope: multibase SHA-256 over the
 * signing input. Two agents independently hashing the same envelope agree.
 */
export function envelopeDigest<T extends JsonValue>(envelope: UnsignedEnvelope<T>): string {
  return encodeMultibase(sha256(envelopeSigningInput(envelope)), 'u');
}

/** Builds and signs an envelope of the given type. */
export async function signEnvelope<T extends JsonValue>(
  signer: Signer,
  typ: string,
  payload: T,
  options: SignEnvelopeOptions = {},
): Promise<SignedEnvelope<T>> {
  if (typeof typ !== 'string' || typ.length === 0) {
    throw new AddError('ENVELOPE_MALFORMED', 'envelope type must be a non-empty string');
  }

  const iat = options.iat ?? nowSeconds();
  if (!Number.isSafeInteger(iat) || iat < 0) {
    throw new AddError('ENVELOPE_MALFORMED', 'iat must be a non-negative integer', { iat });
  }

  const unsigned: UnsignedEnvelope<T> = {
    add: ADD_VERSION,
    typ,
    iss: signer.did,
    iat,
    payload,
  };

  const signature = await signer.sign(envelopeSigningInput(unsigned));
  return { ...unsigned, sig: encodeMultibase(signature, 'u') };
}

export interface VerifiedEnvelope<T extends JsonValue = JsonValue> {
  readonly envelope: SignedEnvelope<T>;
  /** DID of the verified issuer. */
  readonly issuer: string;
  readonly payload: T;
}

/**
 * Verifies an envelope's structure, signature, and freshness.
 *
 * Throws `AddError` with a specific code on every failure path so callers can
 * distinguish a malformed message from a forged one — the two warrant very
 * different responses from an agent.
 */
export async function verifyEnvelope<T extends JsonValue = JsonValue>(
  value: unknown,
  options: VerifyEnvelopeOptions = {},
): Promise<VerifiedEnvelope<T>> {
  const envelope = assertEnvelopeShape(value);

  if (envelope.add !== ADD_VERSION) {
    throw new AddError(
      'ENVELOPE_VERSION_UNSUPPORTED',
      `unsupported ADD version ${JSON.stringify(envelope.add)}; this implementation speaks ${ADD_VERSION}`,
      { got: envelope.add, expected: ADD_VERSION },
    );
  }

  if (options.expectedType !== undefined && envelope.typ !== options.expectedType) {
    throw new AddError(
      'ENVELOPE_TYPE_MISMATCH',
      `expected envelope type ${options.expectedType}, got ${envelope.typ}`,
      { got: envelope.typ, expected: options.expectedType },
    );
  }

  if (options.expectedIssuer !== undefined && envelope.iss !== options.expectedIssuer) {
    throw new AddError(
      'ISSUER_MISMATCH',
      `expected issuer ${options.expectedIssuer}, got ${envelope.iss}`,
      { got: envelope.iss, expected: options.expectedIssuer },
    );
  }

  const now = options.now ?? nowSeconds();
  const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  if (envelope.iat > now + skew) {
    throw new AddError('CLOCK_SKEW', 'envelope was issued in the future', {
      iat: envelope.iat,
      now,
      clockSkewSeconds: skew,
    });
  }
  if (options.maxAgeSeconds !== undefined && envelope.iat < now - options.maxAgeSeconds) {
    throw new AddError('CLOCK_SKEW', 'envelope is older than the accepted maximum age', {
      iat: envelope.iat,
      now,
      maxAgeSeconds: options.maxAgeSeconds,
    });
  }

  // A malformed signature or DID is a client error, not a crypto failure; keep
  // the codes distinct so the caller can tell "garbage" from "forgery".
  let signature: Uint8Array;
  try {
    signature = decodeMultibase(envelope.sig);
  } catch (cause) {
    throw new AddError('SIGNATURE_INVALID', 'signature is not valid multibase', {
      cause: cause instanceof Error ? cause.message : String(cause),
    });
  }

  const publicKey = didKeyToPublicKey(envelope.iss);
  const signingInput = envelopeSigningInput(envelope);
  if (!verifySignature(signature, signingInput, publicKey)) {
    throw new AddError('SIGNATURE_INVALID', 'signature does not verify against the issuer DID', {
      issuer: envelope.iss,
      typ: envelope.typ,
    });
  }

  const verified = envelope as SignedEnvelope<T>;
  return { envelope: verified, issuer: verified.iss, payload: verified.payload };
}

/** The complete set of top-level fields an envelope may carry. */
const ENVELOPE_FIELDS: ReadonlySet<string> = new Set(['add', 'typ', 'iss', 'iat', 'payload', 'sig']);

function assertEnvelopeShape(value: unknown): SignedEnvelope {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new AddError('ENVELOPE_MALFORMED', 'envelope must be a JSON object');
  }

  const record = value as Record<string, unknown>;

  // The signing input enumerates its fields, so anything extra at the top level
  // is unauthenticated data riding along inside a signed message. Reject it
  // rather than let a downstream reader mistake it for verified content.
  for (const key of Object.keys(record)) {
    if (!ENVELOPE_FIELDS.has(key)) {
      throw new AddError(
        'ENVELOPE_MALFORMED',
        `unknown top-level envelope field ${JSON.stringify(key)}; extension data belongs in payload`,
        { field: key },
      );
    }
  }

  for (const field of ['add', 'typ', 'iss', 'sig'] as const) {
    if (typeof record[field] !== 'string' || (record[field] as string).length === 0) {
      throw new AddError('ENVELOPE_MALFORMED', `envelope field "${field}" must be a non-empty string`, {
        field,
      });
    }
  }
  if (!Number.isSafeInteger(record['iat']) || (record['iat'] as number) < 0) {
    throw new AddError('ENVELOPE_MALFORMED', 'envelope field "iat" must be a non-negative integer', {
      field: 'iat',
    });
  }
  if (record['payload'] === undefined) {
    throw new AddError('ENVELOPE_MALFORMED', 'envelope field "payload" is required', {
      field: 'payload',
    });
  }

  return record as unknown as SignedEnvelope;
}
