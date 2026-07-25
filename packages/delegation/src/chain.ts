/**
 * Chain serialization and verification (ADD-DELEG-00 §6, §7).
 */

import {
  AddError,
  bytesToUtf8,
  canonicalize,
  decodeBase64url,
  encodeBase64url,
  envelopeDigest,
  nowSeconds,
  utf8ToBytes,
  verifyEnvelope,
  type JsonValue,
} from '@agentmesh/core';

import {
  assertCaveats,
  effectiveCaveats,
  extractLimits,
  hasStatefulCaveats,
  type Caveat,
  type CaveatRegistry,
  type ConsumptionLimits,
  DEFAULT_CAVEAT_REGISTRY,
} from './caveats.js';
import {
  assertDelegationPayload,
  DELEGATION_TYPE,
  type Delegation,
  type DelegationChain,
} from './delegation.js';
import { findAbilityEscalation, permitsAbility, permitsResource } from './matching.js';
import type { ConsumptionLedger } from './ledger.js';

/** Token format prefix (§6.2). Makes tokens identifiable and greppable. */
export const TOKEN_PREFIX = 'add1.';

/** Default maximum chain length (§6.1). */
export const DEFAULT_MAX_CHAIN_LENGTH = 8;

/** Implementations MUST NOT default above this (§6.1). */
export const MAX_ALLOWED_CHAIN_LENGTH = 16;

/** Default maximum token size, checked before any parsing (§6.2). */
export const DEFAULT_MAX_TOKEN_BYTES = 8192;

/**
 * Serializes a value as an `add1.` token.
 *
 * Used for both delegation chains and invocation envelopes; the caller knows
 * which it expects.
 */
export function encodeToken(value: unknown): string {
  return TOKEN_PREFIX + encodeBase64url(utf8ToBytes(canonicalize(value as JsonValue)));
}

/**
 * Decodes an `add1.` token.
 *
 * The size cap is enforced before decoding, because everything downstream —
 * base64, JSON parsing, canonicalization, signature verification — is work an
 * attacker would otherwise get to choose the cost of.
 */
export function decodeToken(token: unknown, maxBytes: number = DEFAULT_MAX_TOKEN_BYTES): unknown {
  if (typeof token !== 'string' || !token.startsWith(TOKEN_PREFIX)) {
    throw new AddError(
      'DELEGATION_MALFORMED',
      `token must be a string beginning with ${JSON.stringify(TOKEN_PREFIX)}`,
    );
  }
  if (token.length > maxBytes) {
    throw new AddError('DELEGATION_MALFORMED', `token exceeds ${maxBytes} bytes`, {
      length: token.length,
      maxBytes,
    });
  }

  let json: string;
  try {
    json = bytesToUtf8(decodeBase64url(token.slice(TOKEN_PREFIX.length)));
  } catch (cause) {
    throw new AddError('DELEGATION_MALFORMED', 'token body is not valid base64url UTF-8', {
      cause: cause instanceof Error ? cause.message : String(cause),
    });
  }

  try {
    return JSON.parse(json) as unknown;
  } catch (cause) {
    throw new AddError('DELEGATION_MALFORMED', 'token body is not valid JSON', {
      cause: cause instanceof Error ? cause.message : String(cause),
    });
  }
}

export interface VerifyChainOptions {
  /**
   * DIDs whose delegations this verifier accepts as a root of authority.
   *
   * Required, with no default. Every guarantee in this layer reduces to
   * trusting `chain[0].iss`; a default that accepted any root would mean no
   * security at all (§10.3).
   */
  readonly trustedRoots: readonly string[];
  /** Current time, seconds since epoch. Injectable for deterministic tests. */
  readonly now?: number;
  readonly clockSkewSeconds?: number;
  readonly maxChainLength?: number;
  /** If supplied, the chain must permit this ability. */
  readonly ability?: string;
  /** If supplied, the chain must permit this resource. */
  readonly resource?: string;
  readonly caveatRegistry?: CaveatRegistry;
  /** Required when the chain carries stateful caveats (§5.4). */
  readonly ledger?: ConsumptionLedger | undefined;
}

/** What a verified chain actually authorizes. */
export interface EffectiveGrant {
  /** Digest of the root delegation; the key for consumption accounting. */
  readonly chainId: string;
  /** Digest of the final delegation; what an invocation's `prf` must equal. */
  readonly proof: string;
  /** The root authority the chain descends from. */
  readonly subject: string;
  /** The agent entitled to exercise this grant. */
  readonly holder: string;
  readonly can: readonly string[];
  readonly on: string;
  readonly nbf: number;
  readonly exp: number;
  readonly caveats: readonly Caveat[];
  readonly limits: ConsumptionLimits;
  readonly chain: DelegationChain;
}

/**
 * Verifies a delegation chain per §7.
 *
 * Steps run in the specified order and abort at the first failure. Cheap
 * structural checks precede signature verification so that a malformed or
 * over-long chain costs no cryptography.
 */
export async function verifyChain(
  value: unknown,
  options: VerifyChainOptions,
): Promise<EffectiveGrant> {
  const registry = options.caveatRegistry ?? DEFAULT_CAVEAT_REGISTRY;
  const now = options.now ?? nowSeconds();
  const skew = options.clockSkewSeconds ?? 60;
  const maxLength = Math.min(
    options.maxChainLength ?? DEFAULT_MAX_CHAIN_LENGTH,
    MAX_ALLOWED_CHAIN_LENGTH,
  );

  // --- Step 1: structure -------------------------------------------------
  if (!Array.isArray(value) || value.length === 0) {
    throw new AddError('DELEGATION_MALFORMED', 'delegation chain must be a non-empty array');
  }
  if (value.length > maxLength) {
    throw new AddError(
      'DELEGATION_CHAIN_TOO_LONG',
      `chain has ${value.length} links, maximum is ${maxLength}`,
      { length: value.length, maxChainLength: maxLength },
    );
  }

  // --- Step 2: envelopes, and Step 3: payloads ---------------------------
  const chain: Delegation[] = [];
  const payloads = [];
  for (let i = 0; i < value.length; i += 1) {
    const verified = await verifyEnvelope(value[i], {
      expectedType: DELEGATION_TYPE,
      clockSkewSeconds: skew,
      now,
    });
    const link = verified.envelope as Delegation;
    chain.push(link);
    payloads.push(assertDelegationPayload(link.payload, registry, `chain[${i}]`));
  }

  const root = chain[0] as Delegation;

  // --- Step 4: root trust ------------------------------------------------
  if (!options.trustedRoots.includes(root.iss)) {
    throw new AddError(
      'DELEGATION_ROOT_UNTRUSTED',
      `chain root ${root.iss} is not a trusted authority`,
      { root: root.iss },
    );
  }

  // --- Steps 5-7: linkage and attenuation --------------------------------
  for (let i = 1; i < chain.length; i += 1) {
    const parent = payloads[i - 1]!;
    const child = payloads[i]!;
    const link = chain[i]!;

    if (link.iss !== parent.aud) {
      throw new AddError(
        'DELEGATION_CHAIN_BROKEN',
        `chain[${i}] is issued by ${link.iss}, but chain[${i - 1}] delegates to ${parent.aud}`,
        { index: i, issuer: link.iss, expected: parent.aud },
      );
    }

    const escalated = findAbilityEscalation(parent.can, child.can);
    if (escalated !== undefined) {
      throw new AddError(
        'DELEGATION_ESCALATION',
        `chain[${i}] claims ability ${JSON.stringify(escalated)}, which chain[${i - 1}] does not grant`,
        { index: i, ability: escalated, parent: parent.can },
      );
    }

    if (!permitsResource(parent.on, child.on)) {
      throw new AddError(
        'DELEGATION_ESCALATION',
        `chain[${i}] claims resource ${JSON.stringify(child.on)}, which chain[${i - 1}] does not grant`,
        { index: i, resource: child.on, parent: parent.on },
      );
    }
  }

  // --- Step 8: validity window (intersection across links) ---------------
  let effectiveNbf = 0;
  let effectiveExp = Number.MAX_SAFE_INTEGER;
  for (let i = 0; i < chain.length; i += 1) {
    const payload = payloads[i]!;
    effectiveNbf = Math.max(effectiveNbf, payload.nbf ?? (chain[i] as Delegation).iat);
    effectiveExp = Math.min(effectiveExp, payload.exp);
  }

  if (now + skew < effectiveNbf) {
    throw new AddError('DELEGATION_NOT_YET_VALID', 'delegation is not yet valid', {
      nbf: effectiveNbf,
      now,
    });
  }
  if (now - skew > effectiveExp) {
    throw new AddError('DELEGATION_EXPIRED', 'delegation has expired', {
      exp: effectiveExp,
      now,
    });
  }

  // --- Step 9: caveats ---------------------------------------------------
  const caveats = effectiveCaveats(
    payloads.map((payload) => payload.caveats ?? []),
    registry,
  );
  const limits = extractLimits(caveats);

  if (hasStatefulCaveats(caveats, registry) && options.ledger === undefined) {
    // An unenforceable budget is not a satisfied budget (§5.4).
    throw new AddError(
      'DELEGATION_CAVEAT_FAILED',
      'chain carries stateful caveats but no consumption ledger was supplied',
      { caveats: caveats.map((caveat) => caveat.type) },
    );
  }

  const final = payloads[payloads.length - 1]!;
  const finalLink = chain[chain.length - 1] as Delegation;

  // --- Steps 10-11: requested ability and resource -----------------------
  // Each link already narrowed monotonically, so the final link is the
  // effective grant and is the only one that needs consulting.
  if (options.ability !== undefined) {
    if (!final.can.some((granted) => permitsAbility(granted, options.ability as string))) {
      throw new AddError(
        'DELEGATION_ABILITY_DENIED',
        `chain does not permit ability ${JSON.stringify(options.ability)}`,
        { ability: options.ability, granted: final.can },
      );
    }
  }
  if (options.resource !== undefined) {
    if (!permitsResource(final.on, options.resource)) {
      throw new AddError(
        'DELEGATION_RESOURCE_DENIED',
        `chain does not permit resource ${JSON.stringify(options.resource)}`,
        { resource: options.resource, granted: final.on },
      );
    }
  }

  return {
    chainId: envelopeDigest(root),
    proof: envelopeDigest(finalLink),
    subject: root.iss,
    holder: final.aud,
    can: final.can,
    on: final.on,
    nbf: effectiveNbf,
    exp: effectiveExp,
    caveats,
    limits,
    chain,
  };
}

/** Decodes an `add1.` delegation token and verifies it. */
export async function verifyChainToken(
  token: unknown,
  options: VerifyChainOptions & { readonly maxTokenBytes?: number },
): Promise<EffectiveGrant> {
  return verifyChain(decodeToken(token, options.maxTokenBytes ?? DEFAULT_MAX_TOKEN_BYTES), options);
}

/** Re-exported for callers validating caveat lists before minting. */
export { assertCaveats };
