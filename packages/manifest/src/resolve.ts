/**
 * Manifest resolution: well-known URIs and DNS TXT records
 * (ADD-DISCO-00 §3).
 *
 * Fetching is injected rather than performed directly. That keeps this package
 * network-free by default — tests are hermetic, and a caller running inside a
 * private network can supply a fetcher with its own SSRF protections (§8.3)
 * instead of inheriting whatever this library would have done.
 */

import { AddError } from '@agentmesh/core';

import {
  WELL_KNOWN_PATH,
  normalizeDomain,
  verifyManifest,
  type ManifestOrigin,
  type ResolvedManifest,
  type VerifyManifestOptions,
} from './manifest.js';

/** The well-known manifest URI for a domain (§3.1). */
export function wellKnownManifestUrl(domain: string): string {
  return `https://${normalizeDomain(domain)}${WELL_KNOWN_PATH}`;
}

/** The DNS name carrying a domain's ADD record (§3.2). */
export function addDnsName(domain: string): string {
  return `_add.${normalizeDomain(domain)}`;
}

export interface AddDnsRecord {
  readonly v: 'ADD1';
  /** DID of the agent serving this domain. */
  readonly did: string;
  /** Manifest URL. Absent means the well-known URI. */
  readonly manifest?: string;
}

/**
 * Parses an ADD DNS TXT record (§3.2).
 *
 * Unrecognized keys are ignored rather than rejected. This is the one place
 * ADD is deliberately not fail-closed: a TXT record carries no authority. It
 * is a pointer, every security decision is made after fetching and verifying
 * the manifest it points to, and an unknown key here can grant nothing.
 */
export function parseAddDnsRecord(text: unknown): AddDnsRecord {
  if (typeof text !== 'string' || text.length === 0) {
    throw new AddError('DNS_RECORD_MALFORMED', 'TXT record must be a non-empty string');
  }

  const fields = new Map<string, string>();
  for (const part of text.split(';')) {
    const trimmed = part.trim();
    if (trimmed.length === 0) continue;
    const separator = trimmed.indexOf('=');
    if (separator === -1) {
      throw new AddError(
        'DNS_RECORD_MALFORMED',
        `TXT record field ${JSON.stringify(trimmed)} is not key=value`,
      );
    }
    const key = trimmed.slice(0, separator).trim();
    const value = trimmed.slice(separator + 1).trim();
    if (key.length === 0) {
      throw new AddError('DNS_RECORD_MALFORMED', 'TXT record contains an empty key');
    }
    // First occurrence wins, so a trailing duplicate cannot override.
    if (!fields.has(key)) fields.set(key, value);
  }

  const version = fields.get('v');
  if (version !== 'ADD1') {
    throw new AddError(
      'DNS_RECORD_MALFORMED',
      `TXT record version must be ADD1, got ${JSON.stringify(version ?? '')}`,
      { v: version ?? null },
    );
  }

  const did = fields.get('did');
  if (did === undefined || did.length === 0) {
    throw new AddError('DNS_RECORD_MALFORMED', 'TXT record must carry a "did" field');
  }

  const manifest = fields.get('manifest');
  if (manifest !== undefined) {
    let url: URL;
    try {
      url = new URL(manifest);
    } catch {
      throw new AddError('DNS_RECORD_MALFORMED', '"manifest" is not an absolute URL', { manifest });
    }
    if (url.protocol !== 'https:') {
      throw new AddError('DNS_RECORD_MALFORMED', '"manifest" must use https:', { manifest });
    }
  }

  return { v: 'ADD1', did, ...(manifest === undefined ? {} : { manifest }) };
}

/** Serializes an ADD DNS TXT record. */
export function formatAddDnsRecord(record: AddDnsRecord): string {
  const parts = [`v=${record.v}`, `did=${record.did}`];
  if (record.manifest !== undefined) parts.push(`manifest=${record.manifest}`);
  return parts.join('; ');
}

export interface FetchedDocument {
  /** URL the response actually came from, after any redirects. */
  readonly finalUrl: string;
  readonly body: string;
}

/** Retrieves a manifest document. Supplied by the caller. */
export type ManifestFetcher = (url: string) => Promise<FetchedDocument>;

/**
 * Derives the origin from the URL a manifest was actually served from.
 *
 * The *final* URL matters, not the requested one: a manifest fetched from
 * `b.example` after a redirect from `a.example` is a manifest from `b.example`
 * (§3.1).
 */
export function originFromUrl(finalUrl: string, via: ManifestOrigin['via']): ManifestOrigin {
  let url: URL;
  try {
    url = new URL(finalUrl);
  } catch {
    throw new AddError('MANIFEST_MALFORMED', `not an absolute URL: ${finalUrl}`);
  }
  return { domain: normalizeDomain(url.hostname), https: url.protocol === 'https:', via };
}

export interface ResolveManifestOptions extends Omit<VerifyManifestOptions, 'origin'> {
  readonly fetcher: ManifestFetcher;
}

/**
 * Resolves and verifies the manifest published by a domain via §3.1.
 *
 * The origin is derived from where the document was actually served, so the
 * caller cannot accidentally assert domain control it did not observe.
 */
export async function resolveManifestFromDomain(
  domain: string,
  options: ResolveManifestOptions,
): Promise<ResolvedManifest> {
  const requested = wellKnownManifestUrl(domain);
  const document = await options.fetcher(requested);
  const origin = originFromUrl(document.finalUrl, 'well-known');

  const { fetcher: _fetcher, ...verifyOptions } = options;
  return verifyManifest(parseDocument(document.body), { ...verifyOptions, origin });
}

/**
 * Resolves a manifest via a DNS TXT record (§3.2).
 *
 * The record's `did` is checked against the resolved manifest's `subject`,
 * without which a domain could point at a manifest it does not control.
 */
export async function resolveManifestFromDnsRecord(
  domain: string,
  txt: string,
  options: ResolveManifestOptions,
): Promise<ResolvedManifest> {
  const record = parseAddDnsRecord(txt);
  const url = record.manifest ?? wellKnownManifestUrl(domain);
  const document = await options.fetcher(url);

  // The binding comes from the record's publication under `domain`, which the
  // caller established by querying DNS; the manifest may be hosted elsewhere.
  const origin: ManifestOrigin = {
    domain: normalizeDomain(domain),
    https: originFromUrl(document.finalUrl, 'dns').https,
    via: 'dns',
  };

  const { fetcher: _fetcher, ...verifyOptions } = options;
  const resolved = await verifyManifest(parseDocument(document.body), {
    ...verifyOptions,
    origin,
  });

  if (resolved.subject !== record.did) {
    throw new AddError(
      'MANIFEST_SUBJECT_MISMATCH',
      `DNS record names ${record.did} but the manifest describes ${resolved.subject}`,
      { expected: record.did, actual: resolved.subject },
    );
  }
  return resolved;
}

function parseDocument(body: string): unknown {
  try {
    return JSON.parse(body) as unknown;
  } catch (cause) {
    throw new AddError('MANIFEST_MALFORMED', 'manifest document is not valid JSON', {
      cause: cause instanceof Error ? cause.message : String(cause),
    });
  }
}
