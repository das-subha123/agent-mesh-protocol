/**
 * Invocations: exercising a capability with proof of possession
 * (ADD-DELEG-00 §8).
 *
 * A delegation chain on its own is a bearer credential — anyone who intercepts
 * it can present it. An invocation closes that gap: the holder signs a
 * statement naming the service, the command, the resource, the arguments, and
 * the chain it is exercising. A stolen chain is then useless without the
 * holder's key.
 */

import { sha256 } from '@noble/hashes/sha2.js';

import {
  AddError,
  canonicalize,
  encodeMultibase,
  isDidKey,
  nowSeconds,
  signEnvelope,
  utf8ToBytes,
  verifyEnvelope,
  type JsonValue,
  type SignedEnvelope,
  type Signer,
} from '@agentmesh/core';

import { verifyChain, type EffectiveGrant, type VerifyChainOptions } from './chain.js';
import { assertAbility, isConcreteAbility, isConcreteResource, assertResource } from './matching.js';
import { MIN_NONCE_BYTES, randomNonce } from './delegation.js';
import type { ConsumptionLedger, NonceStore } from './ledger.js';

/** Envelope type for an invocation. */
export const INVOCATION_TYPE = 'add/invocation';

/**
 * Domain-separation tag for argument digests (§8.1).
 *
 * Distinct from the envelope tag so an argument digest can never collide with
 * an envelope digest.
 */
const ARGS_DOMAIN_TAG = utf8ToBytes('ADD/0.1:args\n');

const PAYLOAD_MEMBERS = ['aud', 'cmd', 'on', 'prf', 'args', 'nonce', 'exp'] as const;

export interface InvocationPayload {
  /** DID of the service being invoked. */
  readonly aud: string;
  /** The ability being exercised. Always concrete. */
  readonly cmd: string;
  /** The concrete resource. */
  readonly on: string;
  /** Digest of the final delegation in the chain being exercised. */
  readonly prf: string;
  /** Digest of the canonicalized request arguments. */
  readonly args?: string;
  readonly nonce: string;
  readonly exp: number;
}

export type Invocation = SignedEnvelope<JsonValue> & { readonly payload: InvocationPayload };

/**
 * Computes the argument digest that binds an invocation to its request body.
 *
 * ```
 * args = multibase_u( SHA-256( UTF8("ADD/0.1:args\n") || UTF8(JCS(arguments)) ) )
 * ```
 */
export function argumentsDigest(args: unknown): string {
  const canonical = utf8ToBytes(canonicalize(args as JsonValue));
  const input = new Uint8Array(ARGS_DOMAIN_TAG.length + canonical.length);
  input.set(ARGS_DOMAIN_TAG, 0);
  input.set(canonical, ARGS_DOMAIN_TAG.length);
  return encodeMultibase(sha256(input), 'u');
}

function assertInvocationPayload(value: unknown, context = 'invocation'): InvocationPayload {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new AddError('INVOCATION_MALFORMED', `${context}: payload must be an object`);
  }
  const payload = value as Record<string, unknown>;

  for (const key of Object.keys(payload)) {
    if (!(PAYLOAD_MEMBERS as readonly string[]).includes(key)) {
      throw new AddError(
        'INVOCATION_MALFORMED',
        `${context}: unknown payload member ${JSON.stringify(key)}`,
        { member: key },
      );
    }
  }

  if (!isDidKey(payload['aud'])) {
    throw new AddError('INVOCATION_MALFORMED', `${context}: "aud" must be a did:key`, {
      aud: String(payload['aud']),
    });
  }

  // An invocation is an act, not a grant: "I am exercising invoice/*" names no
  // action a verifier could authorize.
  const cmd = assertAbility(payload['cmd'], context);
  if (!isConcreteAbility(cmd)) {
    throw new AddError('INVOCATION_MALFORMED', `${context}: "cmd" must not contain a wildcard`, {
      cmd,
    });
  }
  const on = assertResource(payload['on'], context);
  if (!isConcreteResource(on)) {
    throw new AddError('INVOCATION_MALFORMED', `${context}: "on" must not contain a wildcard`, {
      on,
    });
  }

  for (const field of ['prf', 'nonce'] as const) {
    if (typeof payload[field] !== 'string' || (payload[field] as string).length === 0) {
      throw new AddError(
        'INVOCATION_MALFORMED',
        `${context}: "${field}" must be a non-empty string`,
        { field },
      );
    }
  }

  if (payload['args'] !== undefined && typeof payload['args'] !== 'string') {
    throw new AddError('INVOCATION_MALFORMED', `${context}: "args" must be a string digest`);
  }

  const exp = payload['exp'];
  if (typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp < 0) {
    throw new AddError(
      'INVOCATION_MALFORMED',
      `${context}: "exp" must be a non-negative safe integer`,
    );
  }

  return {
    aud: payload['aud'] as string,
    cmd,
    on,
    prf: payload['prf'] as string,
    ...(payload['args'] === undefined ? {} : { args: payload['args'] as string }),
    nonce: payload['nonce'] as string,
    exp,
  };
}

export interface IssueInvocationOptions {
  /** DID of the service being invoked. */
  readonly aud: string;
  readonly cmd: string;
  readonly on: string;
  /** Digest of the final delegation — `EffectiveGrant.proof`. */
  readonly prf: string;
  /** Request arguments; digested and bound into the signature. */
  readonly args?: unknown;
  /** Pre-computed argument digest, if the arguments are not to hand. */
  readonly argsDigest?: string;
  readonly nonce?: string;
  readonly exp?: number;
  /** Lifetime from `iat`. Sixty seconds is ample for an invocation. */
  readonly ttlSeconds?: number;
  readonly iat?: number;
}

/** Issues an invocation signed by the chain's holder. */
export async function issueInvocation(
  signer: Signer,
  options: IssueInvocationOptions,
): Promise<Invocation> {
  const iat = options.iat ?? nowSeconds();

  if ((options.exp === undefined) === (options.ttlSeconds === undefined)) {
    throw new AddError(
      'INVOCATION_MALFORMED',
      'exactly one of "exp" or "ttlSeconds" must be supplied',
    );
  }
  const exp = options.exp ?? iat + (options.ttlSeconds as number);

  const argsDigest =
    options.argsDigest ?? (options.args === undefined ? undefined : argumentsDigest(options.args));

  const payload = assertInvocationPayload(
    {
      aud: options.aud,
      cmd: options.cmd,
      on: options.on,
      prf: options.prf,
      ...(argsDigest === undefined ? {} : { args: argsDigest }),
      nonce: options.nonce ?? randomNonce(MIN_NONCE_BYTES),
      exp,
    },
    'issueInvocation',
  );

  const envelope = await signEnvelope(signer, INVOCATION_TYPE, payload as unknown as JsonValue, {
    iat,
  });
  return envelope as Invocation;
}

export interface VerifyInvocationOptions extends VerifyChainOptions {
  /** This verifier's own DID. The invocation must be addressed to it. */
  readonly selfDid: string;
  /**
   * Replay cache. Required: ADD-CORE provides no replay protection, so
   * at-most-once semantics come from here and nowhere else (§8.2 step 7).
   */
  readonly nonceStore: NonceStore;
  /** The arguments actually received, checked against the signed digest. */
  readonly args?: unknown;
  /** Consumption to record on success, when the chain carries stateful caveats. */
  readonly consume?: {
    readonly invocations?: number;
    readonly spend?: { readonly currency: string; readonly amountMinor: number };
  };
  /**
   * Longest invocation lifetime this verifier will accept, bounding how long
   * nonces must be retained (§10.6). Defaults to 300 seconds.
   */
  readonly maxInvocationTtlSeconds?: number;
}

export interface VerifiedInvocation {
  readonly invocation: Invocation;
  readonly grant: EffectiveGrant;
  readonly holder: string;
  readonly cmd: string;
  readonly on: string;
}

/**
 * Verifies an invocation and the chain it exercises (§8.2).
 *
 * On success the caller may perform the requested operation; consumption has
 * already been recorded if `consume` was supplied.
 */
export async function verifyInvocation(
  invocationValue: unknown,
  chainValue: unknown,
  options: VerifyInvocationOptions,
): Promise<VerifiedInvocation> {
  const now = options.now ?? nowSeconds();
  const skew = options.clockSkewSeconds ?? 60;
  const maxTtl = options.maxInvocationTtlSeconds ?? 300;

  // Step 1: the invocation envelope itself.
  const verified = await verifyEnvelope(invocationValue, {
    expectedType: INVOCATION_TYPE,
    clockSkewSeconds: skew,
    now,
  });
  const invocation = verified.envelope as Invocation;
  const payload = assertInvocationPayload(invocation.payload);

  // Step 2: addressed to us. Checked early — an invocation for someone else is
  // not ours to evaluate, let alone to record consumption against.
  if (payload.aud !== options.selfDid) {
    throw new AddError(
      'INVOCATION_AUDIENCE_MISMATCH',
      `invocation is addressed to ${payload.aud}, not to ${options.selfDid}`,
      { audience: payload.aud, self: options.selfDid },
    );
  }

  // Step 6: freshness, before the expensive chain verification.
  if (now - skew > payload.exp) {
    throw new AddError('INVOCATION_EXPIRED', 'invocation has expired', { exp: payload.exp, now });
  }
  if (payload.exp - invocation.iat > maxTtl) {
    throw new AddError(
      'INVOCATION_MALFORMED',
      `invocation lifetime ${payload.exp - invocation.iat}s exceeds the accepted maximum of ${maxTtl}s`,
      { ttl: payload.exp - invocation.iat, maxTtl },
    );
  }

  // Steps 5 and the chain itself: the requested command and resource must be
  // permitted by the chain.
  const grant = await verifyChain(chainValue, {
    ...options,
    ability: payload.cmd,
    resource: payload.on,
    now,
    clockSkewSeconds: skew,
  });

  // Step 3: proof of possession — the signer must be the chain's holder.
  if (invocation.iss !== grant.holder) {
    throw new AddError(
      'INVOCATION_HOLDER_MISMATCH',
      `invocation is signed by ${invocation.iss}, but the chain grants to ${grant.holder}`,
      { issuer: invocation.iss, holder: grant.holder },
    );
  }

  // Step 4: the invocation names the chain it was minted against.
  if (payload.prf !== grant.proof) {
    throw new AddError(
      'INVOCATION_PROOF_MISMATCH',
      'invocation "prf" does not match the presented delegation chain',
      { prf: payload.prf, expected: grant.proof },
    );
  }

  // §8.1: without this check the argument binding is decorative — an attacker
  // could swap the request body and the signature would still verify.
  if (payload.args !== undefined) {
    if (options.args === undefined) {
      throw new AddError(
        'INVOCATION_ARGS_MISMATCH',
        'invocation binds an argument digest, but no arguments were supplied to verify against',
      );
    }
    const actual = argumentsDigest(options.args);
    if (actual !== payload.args) {
      throw new AddError(
        'INVOCATION_ARGS_MISMATCH',
        'received arguments do not match the digest signed in the invocation',
        { expected: payload.args, actual },
      );
    }
  }

  // Step 7: at-most-once. Claimed after every other check so a rejected
  // invocation does not burn its nonce.
  const fresh = await options.nonceStore.claim(
    invocation.iss,
    payload.nonce,
    payload.exp + skew,
    now,
  );
  if (!fresh) {
    throw new AddError('INVOCATION_REPLAYED', 'invocation nonce has already been used', {
      holder: invocation.iss,
    });
  }

  if (options.consume !== undefined) {
    const ledger = options.ledger as ConsumptionLedger | undefined;
    if (ledger === undefined) {
      throw new AddError(
        'DELEGATION_CAVEAT_FAILED',
        'consumption was requested but no ledger was supplied',
      );
    }
    await ledger.consume(
      grant.chainId,
      {
        invocations: options.consume.invocations ?? 1,
        spend: options.consume.spend,
      },
      grant.limits,
    );
  }

  return { invocation, grant, holder: grant.holder, cmd: payload.cmd, on: payload.on };
}
