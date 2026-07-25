/**
 * Acknowledgments and receipts (ADD-TRUST-00 §3, §4).
 *
 * Two envelopes rather than one dual-signed object. A combined object would
 * need a second signature-checking routine and would make "which bytes did
 * each party sign?" ambiguous — either the signatures are interchangeable and
 * bound to no role, or one signs over the other and the format acquires a
 * substitution surface. Two envelopes carry the same information with neither
 * problem, and each party can publish its half without waiting.
 */

import { sha256 } from '@noble/hashes/sha2.js';

import {
  AddError,
  encodeMultibase,
  envelopeDigest,
  isDidKey,
  nowSeconds,
  signEnvelope,
  utf8ToBytes,
  verifyEnvelope,
  type JsonValue,
  type SignedEnvelope,
  type Signer,
} from '@agentmesh/core';
import { assertAbility, assertResource, isConcreteAbility, isConcreteResource } from '@agentmesh/delegation';

/** Envelope type for a provider's acceptance of an invocation. */
export const ACK_TYPE = 'add/ack';

/** Envelope type for a party's report of an outcome. */
export const RECEIPT_TYPE = 'add/receipt';

/**
 * Domain-separation tag for response digests (§4.2). Distinct from the envelope
 * and argument tags so a response digest can never be confused with either.
 */
const RESPONSE_DOMAIN_TAG = utf8ToBytes('ADD/0.1:response\n');

export const OUTCOMES = ['success', 'failure', 'timeout', 'refused', 'invalid'] as const;
export type Outcome = (typeof OUTCOMES)[number];

const ACK_MEMBERS = ['inv', 'aud', 'at', 'meta'] as const;
const RECEIPT_MEMBERS = [
  'sub',
  'inv',
  'ack',
  'cmd',
  'on',
  'outcome',
  'at',
  'latencyMs',
  'response',
  'settled',
  'chain',
  'meta',
] as const;
const SETTLED_MEMBERS = ['currency', 'amountMinor'] as const;

const CURRENCY = /^[A-Z]{3}$/;

export interface Settlement {
  readonly currency: string;
  readonly amountMinor: number;
}

export interface AckPayload {
  /** Digest of the invocation being accepted. */
  readonly inv: string;
  /** DID of the client whose invocation this acknowledges. */
  readonly aud: string;
  /** Acceptance time, seconds since the Unix epoch. */
  readonly at: number;
  readonly meta?: Readonly<Record<string, JsonValue>>;
}

export interface ReceiptPayload {
  /** DID of the counterparty this receipt is about. */
  readonly sub: string;
  readonly inv: string;
  /** Digest of the provider's acknowledgment, when held. */
  readonly ack?: string;
  readonly cmd: string;
  readonly on: string;
  readonly outcome: Outcome;
  /** Conclusion time, seconds since the Unix epoch. */
  readonly at: number;
  readonly latencyMs?: number;
  /** Digest of the response body (§4.2). */
  readonly response?: string;
  readonly settled?: Settlement;
  /** Digest of the delegation chain's root, when one was used. */
  readonly chain?: string;
  readonly meta?: Readonly<Record<string, JsonValue>>;
}

export type Ack = SignedEnvelope<JsonValue> & { readonly payload: AckPayload };
export type Receipt = SignedEnvelope<JsonValue> & { readonly payload: ReceiptPayload };

/**
 * Digest of a response body, binding a receipt to what was actually returned.
 *
 * Computed over raw bytes rather than canonical JSON: a response may be any
 * media type, and re-serializing it to canonicalize would change what is being
 * attested.
 */
export function responseDigest(body: Uint8Array | string): string {
  const bytes = typeof body === 'string' ? utf8ToBytes(body) : body;
  const input = new Uint8Array(RESPONSE_DOMAIN_TAG.length + bytes.length);
  input.set(RESPONSE_DOMAIN_TAG, 0);
  input.set(bytes, RESPONSE_DOMAIN_TAG.length);
  return encodeMultibase(sha256(input), 'u');
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

function assertNoExtraMembers(
  value: Record<string, unknown>,
  allowed: readonly string[],
  code: string,
  context: string,
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      throw new AddError(code, `${context}: unknown member ${JSON.stringify(key)}`, { member: key });
    }
  }
}

function assertDigest(value: unknown, field: string, code: string, context: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new AddError(code, `${context}: "${field}" must be a non-empty digest string`, { field });
  }
  return value;
}

function assertUnixSeconds(value: unknown, field: string, code: string, context: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new AddError(code, `${context}: "${field}" must be a non-negative safe integer`, { field });
  }
  return value;
}

/** Validates an acknowledgment payload (§3). */
export function assertAckPayload(value: unknown, context = 'ack'): AckPayload {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new AddError('ACK_MALFORMED', `${context}: payload must be an object`);
  }
  const raw = value as Record<string, unknown>;
  assertNoExtraMembers(raw, ACK_MEMBERS, 'ACK_MALFORMED', context);

  const inv = assertDigest(raw['inv'], 'inv', 'ACK_MALFORMED', context);
  if (!isDidKey(raw['aud'])) {
    throw new AddError('ACK_MALFORMED', `${context}: "aud" must be a did:key`, {
      aud: String(raw['aud']),
    });
  }
  const at = assertUnixSeconds(raw['at'], 'at', 'ACK_MALFORMED', context);

  if (raw['meta'] !== undefined && (typeof raw['meta'] !== 'object' || raw['meta'] === null || Array.isArray(raw['meta']))) {
    throw new AddError('ACK_MALFORMED', `${context}: "meta" must be an object`);
  }

  return {
    inv,
    aud: raw['aud'] as string,
    at,
    ...(raw['meta'] === undefined ? {} : { meta: raw['meta'] as Record<string, JsonValue> }),
  };
}

function assertSettlement(value: unknown, context: string): Settlement {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new AddError('RECEIPT_MALFORMED', `${context}: "settled" must be an object`);
  }
  const raw = value as Record<string, unknown>;
  assertNoExtraMembers(raw, SETTLED_MEMBERS, 'RECEIPT_MALFORMED', `${context}: settled`);

  const currency = raw['currency'];
  if (typeof currency !== 'string' || !CURRENCY.test(currency)) {
    throw new AddError(
      'RECEIPT_MALFORMED',
      `${context}: settled "currency" must match [A-Z]{3}`,
      { currency: String(currency) },
    );
  }
  const amountMinor = raw['amountMinor'];
  if (typeof amountMinor !== 'number' || !Number.isSafeInteger(amountMinor) || amountMinor < 0) {
    throw new AddError(
      'RECEIPT_MALFORMED',
      `${context}: settled "amountMinor" must be a non-negative safe integer`,
    );
  }
  return { currency, amountMinor };
}

/** Validates a receipt payload (§4). */
export function assertReceiptPayload(value: unknown, context = 'receipt'): ReceiptPayload {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new AddError('RECEIPT_MALFORMED', `${context}: payload must be an object`);
  }
  const raw = value as Record<string, unknown>;
  assertNoExtraMembers(raw, RECEIPT_MEMBERS, 'RECEIPT_MALFORMED', context);

  if (!isDidKey(raw['sub'])) {
    throw new AddError('RECEIPT_MALFORMED', `${context}: "sub" must be a did:key`, {
      sub: String(raw['sub']),
    });
  }

  const inv = assertDigest(raw['inv'], 'inv', 'RECEIPT_MALFORMED', context);
  const ack = raw['ack'] === undefined ? undefined : assertDigest(raw['ack'], 'ack', 'RECEIPT_MALFORMED', context);

  // A receipt records one concrete act, so wildcards are meaningless here for
  // the same reason they are forbidden in an invocation (ADD-DELEG-00 §8).
  let cmd: string;
  let on: string;
  try {
    cmd = assertAbility(raw['cmd'], context);
    on = assertResource(raw['on'], context);
  } catch (cause) {
    throw new AddError('RECEIPT_MALFORMED', cause instanceof Error ? cause.message : String(cause));
  }
  if (!isConcreteAbility(cmd)) {
    throw new AddError('RECEIPT_MALFORMED', `${context}: "cmd" must not contain a wildcard`, { cmd });
  }
  if (!isConcreteResource(on)) {
    throw new AddError('RECEIPT_MALFORMED', `${context}: "on" must not contain a wildcard`, { on });
  }

  const outcome = raw['outcome'];
  if (typeof outcome !== 'string' || !(OUTCOMES as readonly string[]).includes(outcome)) {
    throw new AddError(
      'RECEIPT_MALFORMED',
      `${context}: "outcome" must be one of ${OUTCOMES.join(', ')}`,
      { outcome: String(outcome) },
    );
  }

  const at = assertUnixSeconds(raw['at'], 'at', 'RECEIPT_MALFORMED', context);

  const latencyMs =
    raw['latencyMs'] === undefined
      ? undefined
      : assertUnixSeconds(raw['latencyMs'], 'latencyMs', 'RECEIPT_MALFORMED', context);

  const response =
    raw['response'] === undefined
      ? undefined
      : assertDigest(raw['response'], 'response', 'RECEIPT_MALFORMED', context);

  const chain =
    raw['chain'] === undefined ? undefined : assertDigest(raw['chain'], 'chain', 'RECEIPT_MALFORMED', context);

  const settled = raw['settled'] === undefined ? undefined : assertSettlement(raw['settled'], context);

  if (raw['meta'] !== undefined && (typeof raw['meta'] !== 'object' || raw['meta'] === null || Array.isArray(raw['meta']))) {
    throw new AddError('RECEIPT_MALFORMED', `${context}: "meta" must be an object`);
  }

  return {
    sub: raw['sub'] as string,
    inv,
    ...(ack === undefined ? {} : { ack }),
    cmd,
    on,
    outcome: outcome as Outcome,
    at,
    ...(latencyMs === undefined ? {} : { latencyMs }),
    ...(response === undefined ? {} : { response }),
    ...(settled === undefined ? {} : { settled }),
    ...(chain === undefined ? {} : { chain }),
    ...(raw['meta'] === undefined ? {} : { meta: raw['meta'] as Record<string, JsonValue> }),
  };
}

// ---------------------------------------------------------------------------
// Issuing
// ---------------------------------------------------------------------------

export interface IssueAckOptions {
  readonly inv: string;
  readonly aud: string;
  readonly at?: number;
  readonly meta?: Readonly<Record<string, JsonValue>>;
  readonly iat?: number;
}

/** Issues a provider acknowledgment, before the outcome is known (§3.1). */
export async function issueAck(signer: Signer, options: IssueAckOptions): Promise<Ack> {
  const iat = options.iat ?? nowSeconds();
  const payload = assertAckPayload(
    {
      inv: options.inv,
      aud: options.aud,
      at: options.at ?? iat,
      ...(options.meta === undefined ? {} : { meta: options.meta }),
    },
    'issueAck',
  );
  const envelope = await signEnvelope(signer, ACK_TYPE, payload as unknown as JsonValue, { iat });
  return envelope as Ack;
}

export interface IssueReceiptOptions {
  readonly sub: string;
  readonly inv: string;
  readonly ack?: string;
  readonly cmd: string;
  readonly on: string;
  readonly outcome: Outcome;
  readonly at?: number;
  readonly latencyMs?: number;
  readonly response?: string;
  readonly settled?: Settlement;
  readonly chain?: string;
  readonly meta?: Readonly<Record<string, JsonValue>>;
  readonly iat?: number;
}

/** Issues a receipt about a counterparty. */
export async function issueReceipt(
  signer: Signer,
  options: IssueReceiptOptions,
): Promise<Receipt> {
  const iat = options.iat ?? nowSeconds();

  // Checked before signing so the mistake surfaces where it is made.
  if (options.sub === signer.did) {
    throw new AddError(
      'RECEIPT_SELF_ATTESTED',
      'an agent cannot attest itself; a self-attestation establishes nothing',
      { subject: options.sub },
    );
  }

  const payload = assertReceiptPayload(
    {
      sub: options.sub,
      inv: options.inv,
      ...(options.ack === undefined ? {} : { ack: options.ack }),
      cmd: options.cmd,
      on: options.on,
      outcome: options.outcome,
      at: options.at ?? iat,
      ...(options.latencyMs === undefined ? {} : { latencyMs: options.latencyMs }),
      ...(options.response === undefined ? {} : { response: options.response }),
      ...(options.settled === undefined ? {} : { settled: options.settled }),
      ...(options.chain === undefined ? {} : { chain: options.chain }),
      ...(options.meta === undefined ? {} : { meta: options.meta }),
    },
    'issueReceipt',
  );

  const envelope = await signEnvelope(signer, RECEIPT_TYPE, payload as unknown as JsonValue, { iat });
  return envelope as Receipt;
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

export interface VerifyOptions {
  readonly now?: number;
  readonly clockSkewSeconds?: number;
}

export interface VerifiedAck {
  readonly envelope: Ack;
  readonly issuer: string;
  readonly payload: AckPayload;
  readonly digest: string;
}

export interface VerifiedReceipt {
  readonly envelope: Receipt;
  readonly issuer: string;
  readonly payload: ReceiptPayload;
  readonly digest: string;
}

/** Verifies an acknowledgment envelope and payload. */
export async function verifyAck(value: unknown, options: VerifyOptions = {}): Promise<VerifiedAck> {
  const verified = await verifyEnvelope(value, {
    expectedType: ACK_TYPE,
    ...(options.now === undefined ? {} : { now: options.now }),
    ...(options.clockSkewSeconds === undefined ? {} : { clockSkewSeconds: options.clockSkewSeconds }),
  });
  const envelope = verified.envelope as Ack;
  const payload = assertAckPayload(envelope.payload);

  return { envelope, issuer: envelope.iss, payload, digest: envelopeDigest(envelope) };
}

/** Verifies a receipt envelope and payload. */
export async function verifyReceipt(
  value: unknown,
  options: VerifyOptions = {},
): Promise<VerifiedReceipt> {
  const verified = await verifyEnvelope(value, {
    expectedType: RECEIPT_TYPE,
    ...(options.now === undefined ? {} : { now: options.now }),
    ...(options.clockSkewSeconds === undefined ? {} : { clockSkewSeconds: options.clockSkewSeconds }),
  });
  const envelope = verified.envelope as Receipt;
  const payload = assertReceiptPayload(envelope.payload);

  // Structurally meaningless rather than merely weak, so it is rejected
  // outright rather than discounted (§4).
  if (payload.sub === envelope.iss) {
    throw new AddError('RECEIPT_SELF_ATTESTED', 'receipt subject equals its issuer', {
      subject: payload.sub,
    });
  }

  return { envelope, issuer: envelope.iss, payload, digest: envelopeDigest(envelope) };
}
