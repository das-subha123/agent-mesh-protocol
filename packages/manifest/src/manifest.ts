/**
 * Agent manifests (ADD-DISCO-00 §2, §5).
 *
 * A manifest is an ADD-CORE envelope with `typ` set to `add/manifest`, so it
 * needs no new signature-checking code path — a manifest, a delegation, and a
 * receipt all verify identically.
 */

import {
  AddError,
  isDidKey,
  nowSeconds,
  signEnvelope,
  verifyEnvelope,
  type JsonValue,
  type SignedEnvelope,
  type Signer,
} from '@agentmesh/core';
import { assertAbility, assertResource } from '@agentmesh/delegation';

/** Envelope type for a manifest. */
export const MANIFEST_TYPE = 'add/manifest';

/** Path component of the well-known manifest URI (RFC 8615). */
export const WELL_KNOWN_PATH = '/.well-known/agent.json';

const PAYLOAD_MEMBERS = [
  'subject',
  'name',
  'description',
  'domains',
  'endpoints',
  'capabilities',
  'delegation',
  'exp',
  'nbf',
  'meta',
] as const;

const ENDPOINT_MEMBERS = ['id', 'protocol', 'url', 'transport'] as const;
const CAPABILITY_MEMBERS = [
  'ability',
  'on',
  'endpoint',
  'tool',
  'description',
  'input',
  'output',
  'pricing',
] as const;
const DELEGATION_MEMBERS = ['required', 'roots', 'invocationRequired'] as const;
const PRICING_MEMBERS = ['currency', 'amountMinor', 'unit'] as const;

export const ENDPOINT_PROTOCOLS = ['a2a', 'mcp', 'http'] as const;
export type EndpointProtocol = (typeof ENDPOINT_PROTOCOLS)[number];

export const PRICING_UNITS = ['call', 'token', 'second', 'byte'] as const;
export type PricingUnit = (typeof PRICING_UNITS)[number];

const ENDPOINT_ID = /^[A-Za-z0-9._-]{1,64}$/;
const CURRENCY = /^[A-Z]{3}$/;
const DOMAIN_LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

const MAX_NAME = 128;
const MAX_DESCRIPTION = 1024;

export interface ManifestEndpoint {
  readonly id: string;
  readonly protocol: EndpointProtocol;
  readonly url: string;
  readonly transport?: string;
}

export interface ManifestPricing {
  readonly currency: string;
  readonly amountMinor: number;
  readonly unit: PricingUnit;
}

export interface ManifestCapability {
  readonly ability: string;
  readonly on: string;
  readonly endpoint: string;
  readonly tool?: string;
  readonly description?: string;
  readonly input?: JsonValue;
  readonly output?: JsonValue;
  readonly pricing?: ManifestPricing;
}

export interface ManifestDelegationPolicy {
  readonly required?: boolean;
  readonly roots?: readonly string[];
  readonly invocationRequired?: boolean;
}

export interface ManifestPayload {
  readonly subject: string;
  readonly name: string;
  readonly description?: string;
  readonly domains?: readonly string[];
  readonly endpoints: readonly ManifestEndpoint[];
  readonly capabilities: readonly ManifestCapability[];
  readonly delegation?: ManifestDelegationPolicy;
  readonly exp: number;
  readonly nbf?: number;
  readonly meta?: Readonly<Record<string, JsonValue>>;
}

export type Manifest = SignedEnvelope<JsonValue> & { readonly payload: ManifestPayload };

/** How a manifest reached the verifier. Only the first two can bind a domain. */
export type ManifestOriginVia = 'well-known' | 'dns' | 'registry' | 'peer';

/**
 * Where a manifest came from.
 *
 * Required as an explicit input to verification: an API that verifies without
 * being told the origin cannot implement the domain-binding rule, and would
 * produce a "valid" result callers would reasonably misread as
 * domain-verified (§4 rule 3).
 */
export interface ManifestOrigin {
  /** Domain the manifest was retrieved from. */
  readonly domain: string;
  /** Whether retrieval used HTTPS with a validated certificate. */
  readonly https: boolean;
  readonly via: ManifestOriginVia;
}

export interface ResolvedManifest {
  readonly envelope: Manifest;
  readonly subject: string;
  readonly payload: ManifestPayload;
  readonly endpoints: readonly ManifestEndpoint[];
  readonly capabilities: readonly ManifestCapability[];
  readonly delegation: ManifestDelegationPolicy;
  /** Domains whose control is established by the origin (§4). */
  readonly verifiedDomains: readonly string[];
  /** Domains claimed but not established. Surfaced, never silently dropped. */
  readonly unverifiedDomains: readonly string[];
  readonly nbf: number;
  readonly exp: number;
  /** Envelope `iat`, used by registries for monotonic replacement (§6.2). */
  readonly issuedAt: number;
  readonly origin: ManifestOrigin | undefined;
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

function malformed(message: string, details: Record<string, unknown> = {}): AddError {
  return new AddError('MANIFEST_MALFORMED', message, details);
}

function assertObject(value: unknown, context: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw malformed(`${context} must be an object`);
  }
  return value as Record<string, unknown>;
}

function assertNoExtraMembers(
  value: Record<string, unknown>,
  allowed: readonly string[],
  context: string,
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      throw malformed(`${context}: unknown member ${JSON.stringify(key)}`, { member: key });
    }
  }
}

function assertText(value: unknown, field: string, max: number, context: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw malformed(`${context}: "${field}" must be a non-empty string`, { field });
  }
  if (value.length > max) {
    throw malformed(`${context}: "${field}" exceeds ${max} characters`, {
      field,
      length: value.length,
    });
  }
  return value;
}

function assertUnixSeconds(value: unknown, field: string, context: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw malformed(`${context}: "${field}" must be a non-negative safe integer`, { field });
  }
  return value;
}

/**
 * Normalizes a domain for comparison: lowercase, trailing dot removed.
 *
 * Comparison is then exact, which keeps `example.com` from being satisfied by
 * `evil-example.com` or `example.com.attacker.net`.
 */
export function normalizeDomain(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, '');
}

function assertDomain(value: unknown, context: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 253) {
    throw malformed(`${context}: domain must be a string of 1-253 characters`);
  }
  const domain = normalizeDomain(value);
  const labels = domain.split('.');
  if (labels.length < 1 || !labels.every((label) => DOMAIN_LABEL.test(label))) {
    throw malformed(`${context}: ${JSON.stringify(value)} is not a valid domain name`, {
      domain: value,
    });
  }
  return domain;
}

/**
 * Validates an endpoint URL.
 *
 * `https:` is mandatory because the domain binding in §4 derives entirely from
 * TLS; a plaintext endpoint would carry no assurance that the party answering
 * is the party the manifest names, while appearing as though it did.
 */
function assertHttpsUrl(value: unknown, field: string, context: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw malformed(`${context}: "${field}" must be a non-empty string`, { field });
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw malformed(`${context}: "${field}" is not an absolute URL`, { field, url: value });
  }
  if (url.protocol !== 'https:') {
    throw malformed(`${context}: "${field}" must use https:, got ${url.protocol}`, {
      field,
      url: value,
    });
  }
  if (url.hash.length > 0) {
    throw malformed(`${context}: "${field}" must not carry a fragment`, { field, url: value });
  }
  return value;
}

function assertEndpoint(value: unknown, context: string): ManifestEndpoint {
  const raw = assertObject(value, context);
  assertNoExtraMembers(raw, ENDPOINT_MEMBERS, context);

  const id = raw['id'];
  if (typeof id !== 'string' || !ENDPOINT_ID.test(id)) {
    throw malformed(`${context}: "id" must match [A-Za-z0-9._-]{1,64}`, { id: String(id) });
  }

  const protocol = raw['protocol'];
  if (typeof protocol !== 'string' || !(ENDPOINT_PROTOCOLS as readonly string[]).includes(protocol)) {
    throw malformed(
      `${context}: "protocol" must be one of ${ENDPOINT_PROTOCOLS.join(', ')}`,
      { protocol: String(protocol) },
    );
  }

  const url = assertHttpsUrl(raw['url'], 'url', context);
  const transport =
    raw['transport'] === undefined ? undefined : assertText(raw['transport'], 'transport', 64, context);

  return {
    id,
    protocol: protocol as EndpointProtocol,
    url,
    ...(transport === undefined ? {} : { transport }),
  };
}

function assertPricing(value: unknown, context: string): ManifestPricing {
  const raw = assertObject(value, context);
  assertNoExtraMembers(raw, PRICING_MEMBERS, context);

  const currency = raw['currency'];
  if (typeof currency !== 'string' || !CURRENCY.test(currency)) {
    throw malformed(`${context}: "currency" must be an ISO 4217 code matching [A-Z]{3}`, {
      currency: String(currency),
    });
  }

  const amountMinor = raw['amountMinor'];
  if (typeof amountMinor !== 'number' || !Number.isSafeInteger(amountMinor) || amountMinor < 0) {
    throw malformed(`${context}: "amountMinor" must be a non-negative safe integer`, {
      amountMinor: String(amountMinor),
    });
  }

  const unit = raw['unit'];
  if (typeof unit !== 'string' || !(PRICING_UNITS as readonly string[]).includes(unit)) {
    throw malformed(`${context}: "unit" must be one of ${PRICING_UNITS.join(', ')}`, {
      unit: String(unit),
    });
  }

  return { currency, amountMinor, unit: unit as PricingUnit };
}

function assertCapability(value: unknown, context: string): ManifestCapability {
  const raw = assertObject(value, context);
  assertNoExtraMembers(raw, CAPABILITY_MEMBERS, context);

  // Reuses the delegation grammar unchanged, so a capability taken from a
  // manifest can be delegated for with no translation.
  const ability = assertAbility(raw['ability'], context);
  const on = assertResource(raw['on'], context);

  const endpoint = raw['endpoint'];
  if (typeof endpoint !== 'string' || !ENDPOINT_ID.test(endpoint)) {
    throw malformed(`${context}: "endpoint" must reference an endpoint id`, {
      endpoint: String(endpoint),
    });
  }

  const tool = raw['tool'] === undefined ? undefined : assertText(raw['tool'], 'tool', 128, context);
  const description =
    raw['description'] === undefined
      ? undefined
      : assertText(raw['description'], 'description', MAX_DESCRIPTION, context);

  for (const schemaField of ['input', 'output'] as const) {
    if (raw[schemaField] !== undefined) assertObject(raw[schemaField], `${context}: "${schemaField}"`);
  }

  const pricing =
    raw['pricing'] === undefined ? undefined : assertPricing(raw['pricing'], `${context}: pricing`);

  return {
    ability,
    on,
    endpoint,
    ...(tool === undefined ? {} : { tool }),
    ...(description === undefined ? {} : { description }),
    ...(raw['input'] === undefined ? {} : { input: raw['input'] as JsonValue }),
    ...(raw['output'] === undefined ? {} : { output: raw['output'] as JsonValue }),
    ...(pricing === undefined ? {} : { pricing }),
  };
}

function assertDelegationPolicy(value: unknown, context: string): ManifestDelegationPolicy {
  const raw = assertObject(value, context);
  assertNoExtraMembers(raw, DELEGATION_MEMBERS, context);

  for (const flag of ['required', 'invocationRequired'] as const) {
    if (raw[flag] !== undefined && typeof raw[flag] !== 'boolean') {
      throw malformed(`${context}: "${flag}" must be a boolean`, { field: flag });
    }
  }

  let roots: string[] | undefined;
  if (raw['roots'] !== undefined) {
    if (!Array.isArray(raw['roots'])) {
      throw malformed(`${context}: "roots" must be an array`);
    }
    roots = (raw['roots'] as unknown[]).map((root, index) => {
      if (!isDidKey(root)) {
        throw malformed(`${context}: roots[${index}] must be a did:key`, { root: String(root) });
      }
      return root as string;
    });
  }

  return {
    ...(raw['required'] === undefined ? {} : { required: raw['required'] as boolean }),
    ...(roots === undefined ? {} : { roots }),
    ...(raw['invocationRequired'] === undefined
      ? {}
      : { invocationRequired: raw['invocationRequired'] as boolean }),
  };
}

/** Validates a manifest payload's structure (§2). */
export function assertManifestPayload(value: unknown, context = 'manifest'): ManifestPayload {
  const raw = assertObject(value, context);
  assertNoExtraMembers(raw, PAYLOAD_MEMBERS, context);

  if (!isDidKey(raw['subject'])) {
    throw malformed(`${context}: "subject" must be a did:key`, { subject: String(raw['subject']) });
  }

  const name = assertText(raw['name'], 'name', MAX_NAME, context);
  const description =
    raw['description'] === undefined
      ? undefined
      : assertText(raw['description'], 'description', MAX_DESCRIPTION, context);

  let domains: string[] | undefined;
  if (raw['domains'] !== undefined) {
    if (!Array.isArray(raw['domains'])) throw malformed(`${context}: "domains" must be an array`);
    domains = (raw['domains'] as unknown[]).map((domain, index) =>
      assertDomain(domain, `${context}: domains[${index}]`),
    );
  }

  const endpointsRaw = raw['endpoints'];
  if (!Array.isArray(endpointsRaw) || endpointsRaw.length === 0) {
    throw malformed(`${context}: "endpoints" must be a non-empty array`);
  }
  const endpoints = endpointsRaw.map((endpoint, index) =>
    assertEndpoint(endpoint, `${context}: endpoints[${index}]`),
  );

  const seen = new Set<string>();
  for (const endpoint of endpoints) {
    if (seen.has(endpoint.id)) {
      throw new AddError(
        'MANIFEST_DUPLICATE_ID',
        `${context}: endpoint id ${JSON.stringify(endpoint.id)} is declared more than once`,
        { id: endpoint.id },
      );
    }
    seen.add(endpoint.id);
  }

  const capabilitiesRaw = raw['capabilities'];
  if (!Array.isArray(capabilitiesRaw) || capabilitiesRaw.length === 0) {
    throw malformed(`${context}: "capabilities" must be a non-empty array`);
  }
  const capabilities = capabilitiesRaw.map((capability, index) =>
    assertCapability(capability, `${context}: capabilities[${index}]`),
  );

  for (const [index, capability] of capabilities.entries()) {
    if (!seen.has(capability.endpoint)) {
      throw new AddError(
        'MANIFEST_ENDPOINT_UNKNOWN',
        `${context}: capabilities[${index}] references undeclared endpoint ${JSON.stringify(capability.endpoint)}`,
        { endpoint: capability.endpoint },
      );
    }
  }

  const delegation =
    raw['delegation'] === undefined
      ? undefined
      : assertDelegationPolicy(raw['delegation'], `${context}: delegation`);

  const exp = assertUnixSeconds(raw['exp'], 'exp', context);
  const nbf = raw['nbf'] === undefined ? undefined : assertUnixSeconds(raw['nbf'], 'nbf', context);
  if (nbf !== undefined && nbf > exp) {
    throw malformed(`${context}: "nbf" is after "exp"`, { nbf, exp });
  }

  if (raw['meta'] !== undefined) assertObject(raw['meta'], `${context}: "meta"`);

  return {
    subject: raw['subject'] as string,
    name,
    ...(description === undefined ? {} : { description }),
    ...(domains === undefined ? {} : { domains }),
    endpoints,
    capabilities,
    ...(delegation === undefined ? {} : { delegation }),
    exp,
    ...(nbf === undefined ? {} : { nbf }),
    ...(raw['meta'] === undefined ? {} : { meta: raw['meta'] as Record<string, JsonValue> }),
  };
}

// ---------------------------------------------------------------------------
// Issuing
// ---------------------------------------------------------------------------

export interface IssueManifestOptions {
  readonly name: string;
  readonly description?: string;
  readonly domains?: readonly string[];
  readonly endpoints: readonly ManifestEndpoint[];
  readonly capabilities: readonly ManifestCapability[];
  readonly delegation?: ManifestDelegationPolicy;
  readonly exp?: number;
  readonly ttlSeconds?: number;
  readonly nbf?: number;
  readonly meta?: Readonly<Record<string, JsonValue>>;
  readonly iat?: number;
}

/**
 * Signs a manifest describing the signer's own agent.
 *
 * `subject` is taken from the signer rather than accepted as input, because a
 * manifest is self-issued by definition (§2.2).
 */
export async function issueManifest(
  signer: Signer,
  options: IssueManifestOptions,
): Promise<Manifest> {
  const iat = options.iat ?? nowSeconds();

  if ((options.exp === undefined) === (options.ttlSeconds === undefined)) {
    throw malformed('exactly one of "exp" or "ttlSeconds" must be supplied');
  }
  const exp = options.exp ?? iat + (options.ttlSeconds as number);

  const payload = assertManifestPayload(
    {
      subject: signer.did,
      name: options.name,
      ...(options.description === undefined ? {} : { description: options.description }),
      ...(options.domains === undefined ? {} : { domains: options.domains }),
      endpoints: options.endpoints,
      capabilities: options.capabilities,
      ...(options.delegation === undefined ? {} : { delegation: options.delegation }),
      exp,
      ...(options.nbf === undefined ? {} : { nbf: options.nbf }),
      ...(options.meta === undefined ? {} : { meta: options.meta }),
    },
    'issueManifest',
  );

  const envelope = await signEnvelope(signer, MANIFEST_TYPE, payload as unknown as JsonValue, {
    iat,
  });
  return envelope as Manifest;
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

export interface VerifyManifestOptions {
  /**
   * Where this manifest came from. Omit only when the origin genuinely is
   * unknown — every claimed domain is then reported as unverified.
   */
  readonly origin?: ManifestOrigin | undefined;
  /** Fails unless this domain is established by the origin. */
  readonly requireDomain?: string;
  readonly now?: number;
  readonly clockSkewSeconds?: number;
}

/**
 * Determines whether an origin establishes control of a claimed domain (§4).
 *
 * Only HTTPS retrieval from the domain itself, via the well-known path or a
 * DNS record published under it, binds a DID to a domain. A manifest relayed
 * by a registry or a peer proves authorship and nothing about any domain.
 */
export function originVerifiesDomain(
  origin: ManifestOrigin | undefined,
  domain: string,
): boolean {
  if (origin === undefined || !origin.https) return false;
  if (origin.via !== 'well-known' && origin.via !== 'dns') return false;
  return normalizeDomain(origin.domain) === normalizeDomain(domain);
}

/** Verifies a manifest per §5. */
export async function verifyManifest(
  value: unknown,
  options: VerifyManifestOptions = {},
): Promise<ResolvedManifest> {
  const now = options.now ?? nowSeconds();
  const skew = options.clockSkewSeconds ?? 60;

  // Step 1: envelope.
  const verified = await verifyEnvelope(value, {
    expectedType: MANIFEST_TYPE,
    clockSkewSeconds: skew,
    now,
  });
  const envelope = verified.envelope as Manifest;

  // Steps 2, 4, 5: payload structure, endpoint references, id uniqueness.
  const payload = assertManifestPayload(envelope.payload);

  // Step 3: self-issued.
  if (payload.subject !== envelope.iss) {
    throw new AddError(
      'MANIFEST_SUBJECT_MISMATCH',
      `manifest subject ${payload.subject} does not match issuer ${envelope.iss}`,
      { subject: payload.subject, issuer: envelope.iss },
    );
  }

  // Step 6: validity window.
  const nbf = payload.nbf ?? envelope.iat;
  if (now + skew < nbf) {
    throw new AddError('MANIFEST_NOT_YET_VALID', 'manifest is not yet valid', { nbf, now });
  }
  if (now - skew > payload.exp) {
    throw new AddError('MANIFEST_EXPIRED', 'manifest has expired', { exp: payload.exp, now });
  }

  // Step 7: origin partitions claimed domains.
  const claimed = payload.domains ?? [];
  const verifiedDomains: string[] = [];
  const unverifiedDomains: string[] = [];
  for (const domain of claimed) {
    (originVerifiesDomain(options.origin, domain) ? verifiedDomains : unverifiedDomains).push(domain);
  }

  if (options.requireDomain !== undefined) {
    const required = normalizeDomain(options.requireDomain);
    if (!verifiedDomains.some((domain) => normalizeDomain(domain) === required)) {
      throw new AddError(
        'MANIFEST_DOMAIN_UNVERIFIED',
        `manifest does not establish control of ${required}; a signature alone cannot bind a domain`,
        { required, claimed, origin: options.origin ?? null },
      );
    }
  }

  return {
    envelope,
    subject: payload.subject,
    payload,
    endpoints: payload.endpoints,
    capabilities: payload.capabilities,
    delegation: payload.delegation ?? {},
    verifiedDomains,
    unverifiedDomains,
    nbf,
    exp: payload.exp,
    issuedAt: envelope.iat,
    origin: options.origin,
  };
}
