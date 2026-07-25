/**
 * Minting and validating individual delegations (ADD-DELEG-00 §2).
 */

import {
  AddError,
  decodeMultibase,
  encodeMultibase,
  isDidKey,
  nowSeconds,
  signEnvelope,
  type JsonValue,
  type SignedEnvelope,
  type Signer,
} from '@agentmesh/core';

import {
  assertCaveats,
  type Caveat,
  type CaveatRegistry,
  DEFAULT_CAVEAT_REGISTRY,
} from './caveats.js';
import {
  assertAbility,
  assertResource,
  findAbilityEscalation,
  permitsResource,
} from './matching.js';

/** Envelope type for a delegation. */
export const DELEGATION_TYPE = 'add/delegation';

/** Minimum entropy for a nonce, in bytes (§2). */
export const MIN_NONCE_BYTES = 16;

/** The members a delegation payload may carry. Anything else is rejected. */
const PAYLOAD_MEMBERS = ['aud', 'can', 'on', 'exp', 'nbf', 'nonce', 'caveats', 'meta'] as const;

export interface DelegationPayload {
  /** DID of the agent receiving the authority. */
  readonly aud: string;
  /** Abilities granted. Non-empty. */
  readonly can: readonly string[];
  /** Resource the abilities apply to. */
  readonly on: string;
  /** Expiry, seconds since the Unix epoch. */
  readonly exp: number;
  /** Not-valid-before. Defaults to the envelope's `iat`. */
  readonly nbf?: number;
  /** Multibase random value for replay caching. */
  readonly nonce?: string;
  /** Additional restrictions. */
  readonly caveats?: readonly Caveat[];
  /** Non-normative annotations. Never affects authorization. */
  readonly meta?: Readonly<Record<string, JsonValue>>;
}

export type Delegation = SignedEnvelope<JsonValue> & { readonly payload: DelegationPayload };

/** An ordered delegation chain, root first. */
export type DelegationChain = readonly Delegation[];

/** Generates a fresh nonce with {@link MIN_NONCE_BYTES} bytes of entropy. */
export function randomNonce(bytes: number = MIN_NONCE_BYTES): string {
  const buffer = new Uint8Array(Math.max(bytes, MIN_NONCE_BYTES));
  globalThis.crypto.getRandomValues(buffer);
  return encodeMultibase(buffer, 'u');
}

function assertUnixSeconds(value: unknown, field: string, context: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new AddError(
      'DELEGATION_MALFORMED',
      `${context}: "${field}" must be a non-negative safe integer`,
      { field, value: String(value) },
    );
  }
  return value;
}

function assertNonce(value: unknown, context: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new AddError('DELEGATION_MALFORMED', `${context}: "nonce" must be a non-empty string`);
  }
  let decoded: Uint8Array;
  try {
    decoded = decodeMultibase(value);
  } catch (cause) {
    throw new AddError('DELEGATION_MALFORMED', `${context}: "nonce" is not valid multibase`, {
      cause: cause instanceof Error ? cause.message : String(cause),
    });
  }
  if (decoded.length < MIN_NONCE_BYTES) {
    throw new AddError(
      'DELEGATION_MALFORMED',
      `${context}: "nonce" carries ${decoded.length} bytes, minimum is ${MIN_NONCE_BYTES}`,
      { bytes: decoded.length },
    );
  }
  return value;
}

/**
 * Validates a delegation payload's structure (§2, §3, §4, §5).
 *
 * Unknown members are rejected rather than ignored: an unrecognized
 * authorization field is one this verifier cannot enforce, and honoring the
 * token anyway would defeat whatever constraint its author believed they set.
 */
export function assertDelegationPayload(
  value: unknown,
  registry: CaveatRegistry = DEFAULT_CAVEAT_REGISTRY,
  context = 'delegation',
): DelegationPayload {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new AddError('DELEGATION_MALFORMED', `${context}: payload must be an object`);
  }
  const payload = value as Record<string, unknown>;

  for (const key of Object.keys(payload)) {
    if (!(PAYLOAD_MEMBERS as readonly string[]).includes(key)) {
      throw new AddError(
        'DELEGATION_MALFORMED',
        `${context}: unknown payload member ${JSON.stringify(key)}`,
        { member: key },
      );
    }
  }

  if (!isDidKey(payload['aud'])) {
    throw new AddError('DELEGATION_MALFORMED', `${context}: "aud" must be a did:key`, {
      aud: String(payload['aud']),
    });
  }

  const can = payload['can'];
  if (!Array.isArray(can) || can.length === 0) {
    throw new AddError('DELEGATION_MALFORMED', `${context}: "can" must be a non-empty array`);
  }
  const abilities = can.map((ability, index) => assertAbility(ability, `${context}: can[${index}]`));

  const on = assertResource(payload['on'], context);
  const exp = assertUnixSeconds(payload['exp'], 'exp', context);

  const nbf = payload['nbf'] === undefined ? undefined : assertUnixSeconds(payload['nbf'], 'nbf', context);
  if (nbf !== undefined && nbf > exp) {
    throw new AddError('DELEGATION_MALFORMED', `${context}: "nbf" is after "exp"`, { nbf, exp });
  }

  const nonce = payload['nonce'] === undefined ? undefined : assertNonce(payload['nonce'], context);
  const caveats = assertCaveats(payload['caveats'], registry, context);

  const meta = payload['meta'];
  if (meta !== undefined && (typeof meta !== 'object' || meta === null || Array.isArray(meta))) {
    throw new AddError('DELEGATION_MALFORMED', `${context}: "meta" must be an object`);
  }

  return {
    aud: payload['aud'] as string,
    can: abilities,
    on,
    exp,
    ...(nbf === undefined ? {} : { nbf }),
    ...(nonce === undefined ? {} : { nonce }),
    ...(payload['caveats'] === undefined ? {} : { caveats }),
    ...(meta === undefined ? {} : { meta: meta as Record<string, JsonValue> }),
  };
}

export interface IssueDelegationOptions {
  /** DID of the agent receiving the authority. */
  readonly aud: string;
  readonly can: readonly string[];
  readonly on: string;
  /** Absolute expiry. Supply this or {@link ttlSeconds}. */
  readonly exp?: number;
  /** Lifetime from `iat`. Prefer the shortest the task tolerates. */
  readonly ttlSeconds?: number;
  readonly nbf?: number;
  /** Defaults to a fresh random nonce. Pass `null` to omit. */
  readonly nonce?: string | null;
  readonly caveats?: readonly Caveat[];
  readonly meta?: Readonly<Record<string, JsonValue>>;
  /** Issuance time; defaults to now. */
  readonly iat?: number;
  readonly caveatRegistry?: CaveatRegistry;
}

/**
 * Issues a root delegation — one whose issuer is the authority itself.
 *
 * The resulting envelope grants `can` on `on` to `aud` until `exp`.
 */
export async function issueDelegation(
  signer: Signer,
  options: IssueDelegationOptions,
): Promise<Delegation> {
  const registry = options.caveatRegistry ?? DEFAULT_CAVEAT_REGISTRY;
  const iat = options.iat ?? nowSeconds();

  if ((options.exp === undefined) === (options.ttlSeconds === undefined)) {
    throw new AddError(
      'DELEGATION_MALFORMED',
      'exactly one of "exp" or "ttlSeconds" must be supplied',
    );
  }
  const exp = options.exp ?? iat + (options.ttlSeconds as number);

  const nonce = options.nonce === null ? undefined : (options.nonce ?? randomNonce());

  const payload: DelegationPayload = assertDelegationPayload(
    {
      aud: options.aud,
      can: options.can,
      on: options.on,
      exp,
      ...(options.nbf === undefined ? {} : { nbf: options.nbf }),
      ...(nonce === undefined ? {} : { nonce }),
      ...(options.caveats === undefined ? {} : { caveats: options.caveats }),
      ...(options.meta === undefined ? {} : { meta: options.meta }),
    },
    registry,
    'issueDelegation',
  );

  const envelope = await signEnvelope(signer, DELEGATION_TYPE, payload as unknown as JsonValue, {
    iat,
  });
  return envelope as Delegation;
}

/**
 * Extends a chain with a further-attenuated delegation.
 *
 * The narrowing rules are checked here as well as at verification time. That
 * duplication is intentional: a mistake caught at mint time names the exact
 * ability that escalated, whereas the same mistake caught at a remote verifier
 * surfaces as an opaque rejection hours later.
 */
export async function attenuateDelegation(
  signer: Signer,
  parent: DelegationChain,
  options: IssueDelegationOptions,
): Promise<DelegationChain> {
  if (parent.length === 0) {
    throw new AddError('DELEGATION_MALFORMED', 'cannot attenuate an empty chain');
  }
  const last = parent[parent.length - 1] as Delegation;
  const parentPayload = assertDelegationPayload(
    last.payload,
    options.caveatRegistry ?? DEFAULT_CAVEAT_REGISTRY,
    'attenuateDelegation: parent',
  );

  if (signer.did !== parentPayload.aud) {
    throw new AddError(
      'DELEGATION_CHAIN_BROKEN',
      `only the parent's audience may attenuate it: signer is ${signer.did}, parent grants to ${parentPayload.aud}`,
      { signer: signer.did, expected: parentPayload.aud },
    );
  }

  const escalated = findAbilityEscalation(parentPayload.can, options.can);
  if (escalated !== undefined) {
    throw new AddError(
      'DELEGATION_ESCALATION',
      `cannot delegate ability ${JSON.stringify(escalated)}; it is not permitted by the parent grant [${parentPayload.can.join(', ')}]`,
      { ability: escalated, parent: parentPayload.can },
    );
  }

  if (!permitsResource(parentPayload.on, options.on)) {
    throw new AddError(
      'DELEGATION_ESCALATION',
      `cannot delegate resource ${JSON.stringify(options.on)}; it is not permitted by the parent grant ${JSON.stringify(parentPayload.on)}`,
      { resource: options.on, parent: parentPayload.on },
    );
  }

  // A wider validity window is not an escalation: the effective window is the
  // intersection across the chain (§7 step 8), so the parent still governs.
  const child = await issueDelegation(signer, options);
  return [...parent, child];
}
