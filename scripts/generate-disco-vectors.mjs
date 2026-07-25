/**
 * Generates the normative test vectors in `test-vectors/disco/`.
 *
 * As with the other layers, expected values are hand-authored from
 * ADD-DISCO-00 and then ASSERTED against the TypeScript implementation. The
 * domain-binding table in particular is written out case by case: it encodes
 * the one rule that a signature cannot establish domain control, and a table
 * derived from the code would simply restate whatever the code does.
 */

import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { sha256 } from '@noble/hashes/sha2.js';

import {
  createSigner,
  keyPairFromSecretKey,
  signEnvelope,
  utf8ToBytes,
} from '../packages/core/dist/src/index.js';
import {
  InMemoryManifestRegistry,
  formatAddDnsRecord,
  issueManifest,
  originVerifiesDomain,
  parseAddDnsRecord,
  verifyManifest,
  wellKnownManifestUrl,
} from '../packages/manifest/dist/src/index.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OUT_DIR = join(ROOT, 'test-vectors', 'disco');
mkdirSync(OUT_DIR, { recursive: true });

function write(name, doc) {
  writeFileSync(join(OUT_DIR, name), `${JSON.stringify(doc, null, 2)}\n`, 'utf8');
  const count = doc.vectors?.length ?? Object.values(doc).filter(Array.isArray)[0]?.length ?? 0;
  console.log(`  wrote test-vectors/disco/${name}  (${count} vectors)`);
}

const header = (set, description) => ({
  vectorSet: `add-disco/${set}`,
  spec: 'ADD-DISCO-00',
  version: '0.1',
  description,
});

const identity = (label) => {
  const keyPair = keyPairFromSecretKey(sha256(utf8ToBytes(`add-disco-vector/${label}`)));
  return { label, keyPair, signer: createSigner(keyPair), did: keyPair.did };
};

const acme = identity('acme');
const other = identity('other');
const owner = identity('owner');

const BASE = 1750000000;

const ENDPOINTS = [
  { id: 'a2a-main', protocol: 'a2a', url: 'https://api.acme.test/a2a', transport: 'streamable-http' },
  { id: 'mcp-tools', protocol: 'mcp', url: 'https://api.acme.test/mcp' },
];

const CAPABILITIES = [
  {
    ability: 'invoice/read',
    on: 'https://api.acme.test/invoices/*',
    endpoint: 'a2a-main',
    description: 'Fetch a single invoice as structured JSON.',
    pricing: { currency: 'USD', amountMinor: 2, unit: 'call' },
  },
  {
    ability: 'pdf/*',
    on: 'https://api.acme.test/docs/*',
    endpoint: 'mcp-tools',
    tool: 'parse_pdf',
  },
];

const manifest = await issueManifest(acme.signer, {
  name: 'Acme Invoice Agent',
  description: 'Reads invoices and parses documents.',
  domains: ['acme.test', 'www.acme.test'],
  endpoints: ENDPOINTS,
  capabilities: CAPABILITIES,
  delegation: { required: true, roots: [owner.did], invocationRequired: true },
  iat: BASE,
  exp: BASE + 86400,
});

// ---------------------------------------------------------------------------
// Domain binding (§4) — the security core of this layer.
// ---------------------------------------------------------------------------
const domainBindingVectors = [
  {
    name: 'https well-known retrieval from the claimed domain verifies it',
    origin: { domain: 'acme.test', https: true, via: 'well-known' },
    domain: 'acme.test',
    verified: true,
  },
  {
    name: 'a DNS record published under the domain verifies it',
    origin: { domain: 'acme.test', https: true, via: 'dns' },
    domain: 'acme.test',
    verified: true,
  },
  {
    name: 'trailing dot and case are normalized before comparison',
    origin: { domain: 'ACME.test.', https: true, via: 'well-known' },
    domain: 'acme.test',
    verified: true,
  },
  {
    name: 'no origin verifies nothing: a signature cannot bind a domain',
    origin: null,
    domain: 'acme.test',
    verified: false,
  },
  {
    name: 'a manifest relayed by a registry proves authorship, not domain control',
    origin: { domain: 'acme.test', https: true, via: 'registry' },
    domain: 'acme.test',
    verified: false,
  },
  {
    name: 'a manifest received from a peer proves authorship, not domain control',
    origin: { domain: 'acme.test', https: true, via: 'peer' },
    domain: 'acme.test',
    verified: false,
  },
  {
    name: 'plaintext retrieval verifies nothing, because the binding comes from TLS',
    origin: { domain: 'acme.test', https: false, via: 'well-known' },
    domain: 'acme.test',
    verified: false,
  },
  {
    name: 'a lookalike domain does not verify the claim',
    origin: { domain: 'evil-acme.test', https: true, via: 'well-known' },
    domain: 'acme.test',
    verified: false,
  },
  {
    name: 'a suffixed domain does not verify the claim',
    origin: { domain: 'acme.test.attacker.net', https: true, via: 'well-known' },
    domain: 'acme.test',
    verified: false,
  },
  {
    name: 'a subdomain does not verify the parent domain',
    origin: { domain: 'www.acme.test', https: true, via: 'well-known' },
    domain: 'acme.test',
    verified: false,
  },
];

for (const v of domainBindingVectors) {
  assert.equal(
    originVerifiesDomain(v.origin ?? undefined, v.domain),
    v.verified,
    `domain binding: ${v.name}`,
  );
}

// The partition a verifier reports must follow the same rule.
const fromAcme = await verifyManifest(manifest, {
  origin: { domain: 'acme.test', https: true, via: 'well-known' },
  now: BASE + 10,
});
assert.deepEqual(fromAcme.verifiedDomains, ['acme.test']);
assert.deepEqual(fromAcme.unverifiedDomains, ['www.acme.test']);

const fromNowhere = await verifyManifest(manifest, { now: BASE + 10 });
assert.deepEqual(fromNowhere.verifiedDomains, []);
assert.deepEqual(fromNowhere.unverifiedDomains, ['acme.test', 'www.acme.test']);

write(
  'domain-binding.json',
  Object.assign(
    header(
      'domain-binding',
      'Whether an origin establishes control of a claimed domain. A valid signature NEVER suffices; only HTTPS retrieval from the domain via well-known or DNS does.',
    ),
    {
      vectors: domainBindingVectors,
      partition: [
        {
          name: 'well-known retrieval from acme.test',
          origin: { domain: 'acme.test', https: true, via: 'well-known' },
          verifiedDomains: ['acme.test'],
          unverifiedDomains: ['www.acme.test'],
        },
        {
          name: 'origin unknown',
          origin: null,
          verifiedDomains: [],
          unverifiedDomains: ['acme.test', 'www.acme.test'],
        },
      ],
    },
  ),
);

// ---------------------------------------------------------------------------
// Valid manifests (§2, §5)
// ---------------------------------------------------------------------------
const minimal = await issueManifest(other.signer, {
  name: 'Minimal Agent',
  endpoints: [{ id: 'e', protocol: 'http', url: 'https://minimal.test/api' }],
  capabilities: [{ ability: 'ping/send', on: '*', endpoint: 'e' }],
  iat: BASE,
  exp: BASE + 3600,
});

const manifestVectors = [
  {
    name: 'full manifest with domains, pricing, and delegation policy',
    manifest,
    origin: { domain: 'acme.test', https: true, via: 'well-known' },
    now: BASE + 10,
  },
  { name: 'minimal manifest', manifest: minimal, origin: null, now: BASE + 10 },
];

for (const v of manifestVectors) {
  const resolved = await verifyManifest(v.manifest, {
    origin: v.origin ?? undefined,
    now: v.now,
  });
  v.expected = {
    subject: resolved.subject,
    endpointIds: resolved.endpoints.map((e) => e.id),
    abilities: resolved.capabilities.map((c) => c.ability),
    verifiedDomains: resolved.verifiedDomains,
    unverifiedDomains: resolved.unverifiedDomains,
    nbf: resolved.nbf,
    exp: resolved.exp,
    issuedAt: resolved.issuedAt,
    delegation: resolved.delegation,
  };
}

write(
  'manifest.json',
  Object.assign(header('manifest', 'Valid manifests and the resolved view each yields.'), {
    identities: Object.fromEntries(
      [acme, other, owner].map((id) => [
        id.label,
        { did: id.did, secretKeyHex: Buffer.from(id.keyPair.secretKey).toString('hex') },
      ]),
    ),
    vectors: manifestVectors,
  }),
);

// ---------------------------------------------------------------------------
// Invalid manifests (§5, §7)
// ---------------------------------------------------------------------------
const signRaw = (signer, payload, iat = BASE) => signEnvelope(signer, 'add/manifest', payload, { iat });

const validPayload = {
  subject: acme.did,
  name: 'Acme',
  endpoints: [{ id: 'a', protocol: 'a2a', url: 'https://api.acme.test/a2a' }],
  capabilities: [{ ability: 'invoice/read', on: '*', endpoint: 'a' }],
  exp: BASE + 3600,
};

// A genuine forgery: edited after signing.
const tampered = structuredClone(manifest);
tampered.payload.name = 'Not Acme';

// The rest must be validly signed, or verification would abort at the
// signature check and never reach the rule under test.
const subjectMismatch = await signRaw(acme.signer, { ...validPayload, subject: other.did });
const unknownMember = await signRaw(acme.signer, { ...validPayload, superpower: true });
const missingEndpoints = await signRaw(acme.signer, { ...validPayload, endpoints: [] });
const missingCapabilities = await signRaw(acme.signer, { ...validPayload, capabilities: [] });
const duplicateId = await signRaw(acme.signer, {
  ...validPayload,
  endpoints: [
    { id: 'a', protocol: 'a2a', url: 'https://api.acme.test/a2a' },
    { id: 'a', protocol: 'mcp', url: 'https://api.acme.test/mcp' },
  ],
});
const unknownEndpoint = await signRaw(acme.signer, {
  ...validPayload,
  capabilities: [{ ability: 'invoice/read', on: '*', endpoint: 'missing' }],
});
const plaintextEndpoint = await signRaw(acme.signer, {
  ...validPayload,
  endpoints: [{ id: 'a', protocol: 'a2a', url: 'http://api.acme.test/a2a' }],
});
const badAbility = await signRaw(acme.signer, {
  ...validPayload,
  capabilities: [{ ability: 'invoice/read/extra', on: '*', endpoint: 'a' }],
});
const badDomain = await signRaw(acme.signer, { ...validPayload, domains: ['not a domain'] });
const badPricing = await signRaw(acme.signer, {
  ...validPayload,
  capabilities: [
    { ability: 'invoice/read', on: '*', endpoint: 'a', pricing: { currency: 'usd', amountMinor: 1, unit: 'call' } },
  ],
});
const missingExpiry = await signRaw(acme.signer, {
  subject: acme.did,
  name: 'Acme',
  endpoints: validPayload.endpoints,
  capabilities: validPayload.capabilities,
});
const expired = await signRaw(acme.signer, { ...validPayload, exp: BASE - 3600 }, BASE - 7200);
const notYetValid = await signRaw(acme.signer, {
  ...validPayload,
  nbf: BASE + 100000,
  exp: BASE + 200000,
});
const wrongType = await signEnvelope(acme.signer, 'add/delegation', validPayload, { iat: BASE });

const invalidVectors = [
  { name: 'not an object', manifest: 'nope', expectedError: 'ENVELOPE_MALFORMED' },
  { name: 'payload modified after signing', manifest: tampered, expectedError: 'SIGNATURE_INVALID' },
  { name: 'envelope is not a manifest', manifest: wrongType, expectedError: 'ENVELOPE_TYPE_MISMATCH' },
  {
    name: 'subject does not match issuer: a manifest is self-issued',
    manifest: subjectMismatch,
    expectedError: 'MANIFEST_SUBJECT_MISMATCH',
  },
  { name: 'unknown payload member', manifest: unknownMember, expectedError: 'MANIFEST_MALFORMED' },
  { name: 'no endpoints', manifest: missingEndpoints, expectedError: 'MANIFEST_MALFORMED' },
  { name: 'no capabilities', manifest: missingCapabilities, expectedError: 'MANIFEST_MALFORMED' },
  { name: 'duplicate endpoint id', manifest: duplicateId, expectedError: 'MANIFEST_DUPLICATE_ID' },
  {
    name: 'capability references an undeclared endpoint',
    manifest: unknownEndpoint,
    expectedError: 'MANIFEST_ENDPOINT_UNKNOWN',
  },
  {
    name: 'plaintext endpoint url, which would carry no domain assurance',
    manifest: plaintextEndpoint,
    expectedError: 'MANIFEST_MALFORMED',
  },
  {
    name: 'ability violates the delegation grammar',
    manifest: badAbility,
    expectedError: 'DELEGATION_MALFORMED',
  },
  { name: 'malformed domain', manifest: badDomain, expectedError: 'MANIFEST_MALFORMED' },
  { name: 'lowercase currency code', manifest: badPricing, expectedError: 'MANIFEST_MALFORMED' },
  { name: 'missing expiry', manifest: missingExpiry, expectedError: 'MANIFEST_MALFORMED' },
  { name: 'expired manifest', manifest: expired, expectedError: 'MANIFEST_EXPIRED' },
  { name: 'manifest is not yet valid', manifest: notYetValid, expectedError: 'MANIFEST_NOT_YET_VALID' },
  {
    name: 'required domain is not established by the origin',
    manifest,
    requireDomain: 'acme.test',
    origin: { domain: 'acme.test', https: true, via: 'registry' },
    expectedError: 'MANIFEST_DOMAIN_UNVERIFIED',
  },
  {
    name: 'required domain with no origin at all',
    manifest,
    requireDomain: 'acme.test',
    expectedError: 'MANIFEST_DOMAIN_UNVERIFIED',
  },
];

for (const v of invalidVectors) {
  let code;
  try {
    await verifyManifest(v.manifest, {
      now: BASE + 10,
      ...(v.origin === undefined ? {} : { origin: v.origin }),
      ...(v.requireDomain === undefined ? {} : { requireDomain: v.requireDomain }),
    });
  } catch (error) {
    code = error.code;
  }
  assert.equal(code, v.expectedError, `invalid manifest: ${v.name}`);
}

write(
  'manifest-invalid.json',
  Object.assign(
    header(
      'manifest-invalid',
      'Manifests a conformant verifier MUST reject, with the error code it MUST report. Verified at now=1750000010.',
    ),
    { verifyAtUnixSeconds: BASE + 10, vectors: invalidVectors },
  ),
);

// ---------------------------------------------------------------------------
// DNS records (§3.2) and well-known URIs (§3.1)
// ---------------------------------------------------------------------------
const dnsValid = [
  {
    name: 'minimal record',
    txt: `v=ADD1; did=${acme.did}`,
    expected: { v: 'ADD1', did: acme.did },
  },
  {
    name: 'record with an explicit manifest url',
    txt: `v=ADD1; did=${acme.did}; manifest=https://agents.acme.test/a.json`,
    expected: { v: 'ADD1', did: acme.did, manifest: 'https://agents.acme.test/a.json' },
  },
  {
    name: 'unknown keys are ignored, because a TXT record carries no authority',
    txt: `v=ADD1; did=${acme.did}; future=whatever`,
    expected: { v: 'ADD1', did: acme.did },
  },
  {
    name: 'whitespace around separators is tolerated',
    txt: `  v=ADD1 ;  did=${acme.did}  ;  `,
    expected: { v: 'ADD1', did: acme.did },
  },
];

for (const v of dnsValid) {
  assert.deepEqual(parseAddDnsRecord(v.txt), v.expected, `dns: ${v.name}`);
}

const dnsInvalid = [
  { name: 'empty record', txt: '', expectedError: 'DNS_RECORD_MALFORMED' },
  { name: 'missing version', txt: `did=${acme.did}`, expectedError: 'DNS_RECORD_MALFORMED' },
  { name: 'wrong version', txt: `v=ADD2; did=${acme.did}`, expectedError: 'DNS_RECORD_MALFORMED' },
  { name: 'missing did', txt: 'v=ADD1', expectedError: 'DNS_RECORD_MALFORMED' },
  { name: 'field is not key=value', txt: `v=ADD1; did=${acme.did}; bare`, expectedError: 'DNS_RECORD_MALFORMED' },
  {
    name: 'plaintext manifest url',
    txt: `v=ADD1; did=${acme.did}; manifest=http://acme.test/a.json`,
    expectedError: 'DNS_RECORD_MALFORMED',
  },
];

for (const v of dnsInvalid) {
  let code;
  try {
    parseAddDnsRecord(v.txt);
  } catch (error) {
    code = error.code;
  }
  assert.equal(code, v.expectedError, `dns invalid: ${v.name}`);
}

const wellKnownVectors = [
  { domain: 'acme.test', url: 'https://acme.test/.well-known/agent.json' },
  { domain: 'ACME.test.', url: 'https://acme.test/.well-known/agent.json' },
  { domain: 'sub.acme.test', url: 'https://sub.acme.test/.well-known/agent.json' },
];
for (const v of wellKnownVectors) {
  assert.equal(wellKnownManifestUrl(v.domain), v.url, `well-known: ${v.domain}`);
}

assert.equal(
  formatAddDnsRecord({ v: 'ADD1', did: acme.did }),
  `v=ADD1; did=${acme.did}`,
  'dns record round-trip',
);

write(
  'resolution.json',
  Object.assign(
    header('resolution', 'DNS TXT record parsing and well-known URI construction.'),
    { wellKnown: wellKnownVectors, invalid: dnsInvalid, vectors: dnsValid },
  ),
);

// ---------------------------------------------------------------------------
// Registry queries (§6)
// ---------------------------------------------------------------------------
const registry = new InMemoryManifestRegistry();
await registry.publish(manifest, { now: BASE + 10 });
await registry.publish(minimal, { now: BASE + 10 });

const queryVectors = [
  {
    name: 'exact ability match',
    query: { ability: 'invoice/read', now: BASE + 10 },
    expectedSubjects: [acme.did],
  },
  {
    name: 'a wildcard capability matches a concrete request',
    query: { ability: 'pdf/parse', now: BASE + 10 },
    expectedSubjects: [acme.did],
  },
  {
    name: 'ability plus resource narrows the candidate set',
    query: { ability: 'invoice/read', resource: 'https://api.acme.test/invoices/42', now: BASE + 10 },
    expectedSubjects: [acme.did],
  },
  {
    name: 'a resource outside the declared pattern matches nothing',
    query: { ability: 'invoice/read', resource: 'https://api.acme.test/payroll/1', now: BASE + 10 },
    expectedSubjects: [],
  },
  {
    name: 'an unoffered ability matches nothing',
    query: { ability: 'invoice/delete', now: BASE + 10 },
    expectedSubjects: [],
  },
  {
    name: 'a manifest serving every resource matches any resource',
    query: { ability: 'ping/send', resource: 'https://anything.test/x', now: BASE + 10 },
    expectedSubjects: [other.did],
  },
  {
    name: 'expired manifests are never returned',
    query: { ability: 'invoice/read', now: BASE + 200000 },
    expectedSubjects: [],
  },
];

for (const v of queryVectors) {
  const found = await registry.find(v.query);
  assert.deepEqual(
    found.map((m) => m.subject),
    v.expectedSubjects,
    `registry query: ${v.name}`,
  );
}

// Monotonic replacement (§6.2): an older manifest must not displace a newer one.
const newer = await issueManifest(acme.signer, {
  name: 'Acme Invoice Agent v2',
  endpoints: ENDPOINTS,
  capabilities: CAPABILITIES,
  iat: BASE + 500,
  exp: BASE + 86400,
});
await registry.publish(newer, { now: BASE + 510 });
assert.equal((await registry.get(acme.did, BASE + 510)).payload.name, 'Acme Invoice Agent v2');

await registry.publish(manifest, { now: BASE + 510 });
assert.equal(
  (await registry.get(acme.did, BASE + 510)).payload.name,
  'Acme Invoice Agent v2',
  'replaying an older manifest must not reinstate retired endpoints',
);

write(
  'registry.json',
  Object.assign(
    header('registry', 'Exact-match registry queries, using the ADD-DELEG matching predicates unchanged.'),
    { vectors: queryVectors },
  ),
);

console.log('\nAll discovery vectors generated and cross-validated.');
