/**
 * ADD-DISCO-00 conformance suite for the TypeScript implementation.
 *
 * Vector-driven assertions run against `test-vectors/disco/`, shared with the
 * Python implementation. Resolution behavior — redirects changing the origin,
 * DNS subject checks — is exercised with a stub fetcher, so the suite stays
 * hermetic and never touches the network.
 */

import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createSigner, isAddError, keyPairFromSecretKey, type AddError } from '@agentmesh/core';

import {
  InMemoryManifestRegistry,
  addDnsName,
  formatAddDnsRecord,
  issueManifest,
  originFromUrl,
  originVerifiesDomain,
  parseAddDnsRecord,
  requireManifest,
  resolveManifestFromDnsRecord,
  resolveManifestFromDomain,
  verifyManifest,
  wellKnownManifestUrl,
  type ManifestFetcher,
  type ManifestOrigin,
} from '../src/index.js';

const VECTOR_DIR = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
  '..',
  'test-vectors',
  'disco',
);

function load<T>(file: string): T {
  return JSON.parse(readFileSync(join(VECTOR_DIR, file), 'utf8')) as T;
}

async function expectCode(fn: () => Promise<unknown>, context: string): Promise<string> {
  try {
    await fn();
  } catch (error) {
    assert.ok(isAddError(error), `${context}: expected AddError, got ${String(error)}`);
    return (error as AddError).code;
  }
  assert.fail(`${context}: expected a rejection, but the call resolved`);
}

const BASE = 1750000000;

// ---------------------------------------------------------------------------

describe('ADD-DISCO-00 §4 domain binding', () => {
  const { vectors, partition } = load<{
    vectors: { name: string; origin: ManifestOrigin | null; domain: string; verified: boolean }[];
    partition: {
      name: string;
      origin: ManifestOrigin | null;
      verifiedDomains: string[];
      unverifiedDomains: string[];
    }[];
  }>('domain-binding.json');

  for (const v of vectors) {
    it(v.name, () => {
      assert.equal(originVerifiesDomain(v.origin ?? undefined, v.domain), v.verified);
    });
  }

  const { vectors: manifests } = load<{ vectors: { manifest: unknown }[] }>('manifest.json');
  const full = manifests[0]!.manifest;

  for (const v of partition) {
    it(`partitions claimed domains: ${v.name}`, async () => {
      const resolved = await verifyManifest(full, {
        origin: v.origin ?? undefined,
        now: BASE + 10,
      });
      assert.deepEqual([...resolved.verifiedDomains], v.verifiedDomains);
      assert.deepEqual([...resolved.unverifiedDomains], v.unverifiedDomains);
    });
  }
});

describe('ADD-DISCO-00 §5 manifest verification', () => {
  interface ManifestVector {
    name: string;
    manifest: unknown;
    origin: ManifestOrigin | null;
    now: number;
    expected: {
      subject: string;
      endpointIds: string[];
      abilities: string[];
      verifiedDomains: string[];
      unverifiedDomains: string[];
      nbf: number;
      exp: number;
      issuedAt: number;
      delegation: Record<string, unknown>;
    };
  }
  const { vectors } = load<{ vectors: ManifestVector[] }>('manifest.json');

  for (const v of vectors) {
    it(`resolves ${v.name}`, async () => {
      const resolved = await verifyManifest(v.manifest, {
        origin: v.origin ?? undefined,
        now: v.now,
      });
      assert.equal(resolved.subject, v.expected.subject);
      assert.deepEqual(
        resolved.endpoints.map((e) => e.id),
        v.expected.endpointIds,
      );
      assert.deepEqual(
        resolved.capabilities.map((c) => c.ability),
        v.expected.abilities,
      );
      assert.deepEqual([...resolved.verifiedDomains], v.expected.verifiedDomains);
      assert.deepEqual([...resolved.unverifiedDomains], v.expected.unverifiedDomains);
      assert.equal(resolved.nbf, v.expected.nbf);
      assert.equal(resolved.exp, v.expected.exp);
      assert.equal(resolved.issuedAt, v.expected.issuedAt);
      assert.deepEqual(resolved.delegation, v.expected.delegation);
    });
  }
});

describe('ADD-DISCO-00 §5 verification rejects invalid manifests', () => {
  const { vectors, verifyAtUnixSeconds } = load<{
    verifyAtUnixSeconds: number;
    vectors: {
      name: string;
      manifest: unknown;
      origin?: ManifestOrigin;
      requireDomain?: string;
      expectedError: string;
    }[];
  }>('manifest-invalid.json');

  for (const v of vectors) {
    it(`rejects ${v.name} with ${v.expectedError}`, async () => {
      const code = await expectCode(
        () =>
          verifyManifest(v.manifest, {
            now: verifyAtUnixSeconds,
            ...(v.origin === undefined ? {} : { origin: v.origin }),
            ...(v.requireDomain === undefined ? {} : { requireDomain: v.requireDomain }),
          }),
        v.name,
      );
      assert.equal(code, v.expectedError);
    });
  }
});

describe('ADD-DISCO-00 §3 resolution', () => {
  const { vectors, invalid, wellKnown } = load<{
    vectors: { name: string; txt: string; expected: Record<string, string> }[];
    invalid: { name: string; txt: string; expectedError: string }[];
    wellKnown: { domain: string; url: string }[];
  }>('resolution.json');

  for (const v of wellKnown) {
    it(`builds the well-known URI for ${v.domain}`, () => {
      assert.equal(wellKnownManifestUrl(v.domain), v.url);
    });
  }

  for (const v of vectors) {
    it(`parses DNS record: ${v.name}`, () => {
      assert.deepEqual(parseAddDnsRecord(v.txt), v.expected);
    });
  }

  for (const v of invalid) {
    it(`rejects DNS record: ${v.name}`, async () => {
      const code = await expectCode(async () => parseAddDnsRecord(v.txt), v.name);
      assert.equal(code, v.expectedError);
    });
  }

  it('round-trips a formatted record', () => {
    const record = { v: 'ADD1', did: 'did:key:z6MkExample', manifest: 'https://a.test/m.json' } as const;
    assert.deepEqual(parseAddDnsRecord(formatAddDnsRecord(record)), record);
  });

  it('builds the DNS name for a domain', () => {
    assert.equal(addDnsName('ACME.test.'), '_add.acme.test');
  });

  it('derives origin from the final URL, not the requested one', () => {
    assert.deepEqual(originFromUrl('https://b.example/x', 'well-known'), {
      domain: 'b.example',
      https: true,
      via: 'well-known',
    });
    assert.equal(originFromUrl('http://b.example/x', 'well-known').https, false);
  });
});

describe('ADD-DISCO-00 §3 resolution with a stub fetcher', () => {
  const { identities, vectors } = load<{
    identities: Record<string, { did: string; secretKeyHex: string }>;
    vectors: { manifest: unknown }[];
  }>('manifest.json');

  const full = vectors[0]!.manifest;
  const acmeDid = identities['acme']!.did;

  const fetcherReturning = (body: unknown, finalUrl: string): ManifestFetcher =>
    async () => ({ finalUrl, body: JSON.stringify(body) });

  it('resolves a manifest from its own domain and verifies that domain', async () => {
    const resolved = await resolveManifestFromDomain('acme.test', {
      fetcher: fetcherReturning(full, 'https://acme.test/.well-known/agent.json'),
      now: BASE + 10,
    });
    assert.deepEqual([...resolved.verifiedDomains], ['acme.test']);
  });

  it('treats a cross-origin redirect as changing the origin', async () => {
    // Requested acme.test, served from elsewhere: acme.test is NOT verified.
    const resolved = await resolveManifestFromDomain('acme.test', {
      fetcher: fetcherReturning(full, 'https://mirror.example/.well-known/agent.json'),
      now: BASE + 10,
    });
    assert.deepEqual([...resolved.verifiedDomains], []);
    assert.deepEqual([...resolved.unverifiedDomains], ['acme.test', 'www.acme.test']);
  });

  it('fails a required domain when a redirect moved the origin', async () => {
    const code = await expectCode(
      () =>
        resolveManifestFromDomain('acme.test', {
          fetcher: fetcherReturning(full, 'https://mirror.example/.well-known/agent.json'),
          now: BASE + 10,
          requireDomain: 'acme.test',
        }),
      'redirected',
    );
    assert.equal(code, 'MANIFEST_DOMAIN_UNVERIFIED');
  });

  it('rejects a document that is not JSON', async () => {
    const code = await expectCode(
      () =>
        resolveManifestFromDomain('acme.test', {
          fetcher: async () => ({ finalUrl: 'https://acme.test/.well-known/agent.json', body: '<html>' }),
          now: BASE + 10,
        }),
      'not json',
    );
    assert.equal(code, 'MANIFEST_MALFORMED');
  });

  it('resolves via a DNS record whose did matches the manifest subject', async () => {
    const resolved = await resolveManifestFromDnsRecord(
      'acme.test',
      `v=ADD1; did=${acmeDid}; manifest=https://agents.acme.test/a.json`,
      {
        fetcher: fetcherReturning(full, 'https://agents.acme.test/a.json'),
        now: BASE + 10,
      },
    );
    // The binding comes from the record's publication under acme.test, even
    // though the document itself is hosted on another host.
    assert.deepEqual([...resolved.verifiedDomains], ['acme.test']);
  });

  it('rejects a DNS record pointing at a manifest it does not describe', async () => {
    const code = await expectCode(
      () =>
        resolveManifestFromDnsRecord('acme.test', `v=ADD1; did=${identities['other']!.did}`, {
          fetcher: fetcherReturning(full, 'https://acme.test/.well-known/agent.json'),
          now: BASE + 10,
        }),
      'dns subject mismatch',
    );
    assert.equal(code, 'MANIFEST_SUBJECT_MISMATCH');
  });
});

describe('ADD-DISCO-00 §6 registry', () => {
  const { vectors: queries } = load<{
    vectors: {
      name: string;
      query: { ability: string; resource?: string; now: number };
      expectedSubjects: string[];
    }[];
  }>('registry.json');

  const { vectors: manifests } = load<{ vectors: { manifest: unknown }[] }>('manifest.json');

  let registry: InMemoryManifestRegistry;

  beforeEach(async () => {
    registry = new InMemoryManifestRegistry();
    for (const v of manifests) await registry.publish(v.manifest, { now: BASE + 10 });
  });

  for (const v of queries) {
    it(v.name, async () => {
      const found = await registry.find(v.query);
      assert.deepEqual(
        found.map((m) => m.subject),
        v.expectedSubjects,
      );
    });
  }

  it('refuses to index a manifest that fails verification', async () => {
    const code = await expectCode(
      () => registry.publish({ not: 'a manifest' }, { now: BASE + 10 }),
      'invalid publish',
    );
    assert.equal(code, 'ENVELOPE_MALFORMED');
  });

  it('never returns an expired manifest', async () => {
    assert.equal(await registry.get(manifestSubject(manifests[0]!.manifest), BASE + 200000), undefined);
  });

  it('throws REGISTRY_NOT_FOUND for an unknown subject', async () => {
    const code = await expectCode(
      () => requireManifest(registry, 'did:key:z6MkUnknown', BASE + 10),
      'unknown',
    );
    assert.equal(code, 'REGISTRY_NOT_FOUND');
  });
});

describe('ADD-DISCO-00 §6.2 monotonic replacement', () => {
  const { identities } = load<{ identities: Record<string, { did: string; secretKeyHex: string }> }>(
    'manifest.json',
  );
  const signer = createSigner(
    keyPairFromSecretKey(Uint8Array.from(Buffer.from(identities['acme']!.secretKeyHex, 'hex'))),
  );

  const build = (name: string, iat: number) =>
    issueManifest(signer, {
      name,
      endpoints: [{ id: 'a', protocol: 'a2a', url: 'https://api.acme.test/a2a' }],
      capabilities: [{ ability: 'invoice/read', on: '*', endpoint: 'a' }],
      iat,
      exp: BASE + 86400,
    });

  it('replaces an entry with a newer manifest', async () => {
    const registry = new InMemoryManifestRegistry();
    await registry.publish(await build('v1', BASE), { now: BASE + 10 });
    await registry.publish(await build('v2', BASE + 500), { now: BASE + 510 });
    assert.equal((await registry.get(signer.did, BASE + 510))?.payload.name, 'v2');
  });

  it('ignores a replayed older manifest, so retired endpoints cannot be reinstated', async () => {
    const registry = new InMemoryManifestRegistry();
    const older = await build('v1', BASE);
    await registry.publish(await build('v2', BASE + 500), { now: BASE + 510 });
    await registry.publish(older, { now: BASE + 510 });
    assert.equal((await registry.get(signer.did, BASE + 510))?.payload.name, 'v2');
  });

  it('ignores a manifest with an identical iat', async () => {
    const registry = new InMemoryManifestRegistry();
    await registry.publish(await build('first', BASE), { now: BASE + 10 });
    await registry.publish(await build('second', BASE), { now: BASE + 10 });
    assert.equal((await registry.get(signer.did, BASE + 10))?.payload.name, 'first');
  });
});

function manifestSubject(manifest: unknown): string {
  return (manifest as { iss: string }).iss;
}
