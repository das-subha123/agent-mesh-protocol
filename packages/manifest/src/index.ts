/**
 * `@agentmesh/manifest` — ADD Protocol Layer 1, Phase A.
 *
 * Signed agent manifests, well-known and DNS resolution, and exact-match
 * registries. No embeddings, no vector index, no ML dependency: a developer can
 * publish `agent.json` and resolve it from a laptop. Semantic ranking is a
 * separate, optional layer over the candidate set this produces.
 *
 * Specification: `spec/add-disco-00.md`.
 */

export {
  ENDPOINT_PROTOCOLS,
  MANIFEST_TYPE,
  PRICING_UNITS,
  WELL_KNOWN_PATH,
  assertManifestPayload,
  issueManifest,
  normalizeDomain,
  originVerifiesDomain,
  verifyManifest,
  type EndpointProtocol,
  type IssueManifestOptions,
  type Manifest,
  type ManifestCapability,
  type ManifestDelegationPolicy,
  type ManifestEndpoint,
  type ManifestOrigin,
  type ManifestOriginVia,
  type ManifestPayload,
  type ManifestPricing,
  type PricingUnit,
  type ResolvedManifest,
  type VerifyManifestOptions,
} from './manifest.js';

export {
  addDnsName,
  formatAddDnsRecord,
  originFromUrl,
  parseAddDnsRecord,
  resolveManifestFromDnsRecord,
  resolveManifestFromDomain,
  wellKnownManifestUrl,
  type AddDnsRecord,
  type FetchedDocument,
  type ManifestFetcher,
  type ResolveManifestOptions,
} from './resolve.js';

export {
  InMemoryManifestRegistry,
  requireManifest,
  type ManifestQuery,
  type ManifestRegistry,
  type PublishOptions,
} from './registry.js';

/** Error codes added by ADD-DISCO-00 §7. */
export type DiscoErrorCode =
  | 'MANIFEST_MALFORMED'
  | 'MANIFEST_EXPIRED'
  | 'MANIFEST_NOT_YET_VALID'
  | 'MANIFEST_SUBJECT_MISMATCH'
  | 'MANIFEST_ENDPOINT_UNKNOWN'
  | 'MANIFEST_DUPLICATE_ID'
  | 'MANIFEST_DOMAIN_UNVERIFIED'
  | 'DNS_RECORD_MALFORMED'
  | 'REGISTRY_NOT_FOUND';
