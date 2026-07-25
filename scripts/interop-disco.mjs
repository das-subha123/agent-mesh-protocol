/**
 * Cross-language interop harness for ADD-DISCO (TypeScript side).
 *
 * Usage:
 *   node scripts/interop-disco.mjs emit  <out.json> [count]
 *   node scripts/interop-disco.mjs check <in.json>
 *
 * See scripts/interop-disco.py for the mirror image.
 */

import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

import { sha256 } from '@noble/hashes/sha2.js';

import {
  createSigner,
  envelopeDigest,
  keyPairFromSecretKey,
  utf8ToBytes,
} from '../packages/core/dist/src/index.js';
import {
  InMemoryManifestRegistry,
  issueManifest,
  verifyManifest,
} from '../packages/manifest/dist/src/index.js';

const BASE = 1750000000;

const ABILITIES = ['invoice/read', 'invoice/*', 'pdf/parse', 'ping/send', '*'];
const RESOURCES = ['*', 'https://ex.test/a/*', 'https://ex.test/a/b/c', 'https://ex.test/docs/*'];
const PROTOCOLS = ['a2a', 'mcp', 'http'];
const NAMES = ['Acme Agent', 'cafe € agent', '\u{1F600} bot', 'Agent with "quotes"'];

const QUERIES = [
  { ability: 'invoice/read', resource: null },
  { ability: 'pdf/parse', resource: 'https://ex.test/docs/1' },
  { ability: 'ping/send', resource: 'https://ex.test/a/b/c' },
  { ability: 'invoice/delete', resource: null },
];

function makeRng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const randInt = (rng, min, max) => min + Math.floor(rng() * (max - min + 1));
const pick = (rng, items) => items[Math.floor(rng() * items.length)];

function identity(label) {
  const keyPair = keyPairFromSecretKey(sha256(utf8ToBytes(`add-disco-interop/${label}`)));
  return { signer: createSigner(keyPair), keyPair };
}

const resolvedOf = (resolved) => ({
  subject: resolved.subject,
  verifiedDomains: [...resolved.verifiedDomains],
  unverifiedDomains: [...resolved.unverifiedDomains],
  nbf: resolved.nbf,
  exp: resolved.exp,
  issuedAt: resolved.issuedAt,
  delegation: resolved.delegation,
  endpointIds: resolved.endpoints.map((e) => e.id),
  abilities: resolved.capabilities.map((c) => c.ability),
});

const queryRegistry = async (registry, query) =>
  (
    await registry.find({
      ability: query.ability,
      ...(query.resource === null ? {} : { resource: query.resource }),
      now: BASE + 200,
    })
  ).map((m) => m.subject);

async function emit(path, count) {
  const rng = makeRng(20260725);
  const cases = [];
  const registry = new InMemoryManifestRegistry();

  for (let index = 0; index < count; index += 1) {
    const { signer, keyPair } = identity(`${index}`);
    const endpointCount = randInt(rng, 1, 3);

    const endpoints = [];
    for (let i = 0; i < endpointCount; i += 1) {
      const endpoint = {
        id: `ep-${i}`,
        protocol: pick(rng, PROTOCOLS),
        url: `https://svc${index}.test/e${i}`,
      };
      if (rng() < 0.5) endpoint.transport = 'streamable-http';
      endpoints.push(endpoint);
    }

    const capabilities = [];
    for (let i = 0; i < randInt(rng, 1, 3); i += 1) {
      const capability = {
        ability: pick(rng, ABILITIES),
        on: pick(rng, RESOURCES),
        endpoint: `ep-${randInt(rng, 0, endpointCount - 1)}`,
      };
      if (rng() < 0.5) capability.tool = `tool_${i}`;
      if (rng() < 0.5) capability.description = 'Does € things \u{1F600}';
      if (rng() < 0.5) {
        capability.pricing = {
          currency: pick(rng, ['USD', 'EUR']),
          amountMinor: randInt(rng, 0, 10000),
          unit: pick(rng, ['call', 'token', 'second', 'byte']),
        };
      }
      capabilities.push(capability);
    }

    const options = {
      name: pick(rng, NAMES),
      endpoints,
      capabilities,
      iat: BASE + index,
      exp: BASE + 86400,
    };
    if (rng() < 0.6) options.domains = [`svc${index}.test`, `www.svc${index}.test`];
    if (rng() < 0.5) options.description = 'A service that does € things';
    if (rng() < 0.5) {
      options.delegation = {
        required: true,
        roots: [identity(`root-${index}`).signer.did],
        invocationRequired: rng() < 0.5,
      };
    }
    if (rng() < 0.3) options.meta = { region: 'eu', tier: randInt(rng, 1, 3) };

    const manifest = await issueManifest(signer, options);
    const origin = { domain: `svc${index}.test`, https: true, via: 'well-known' };
    const resolved = await verifyManifest(manifest, { origin, now: BASE + 200 });
    await registry.publish(manifest, { origin, now: BASE + 200 });

    cases.push({
      index,
      secretKeyHex: Buffer.from(keyPair.secretKey).toString('hex'),
      manifest,
      origin,
      digest: envelopeDigest(manifest),
      resolved: resolvedOf(resolved),
    });
  }

  const queries = [];
  for (const query of QUERIES) {
    queries.push({ query, subjects: await queryRegistry(registry, query) });
  }

  writeFileSync(path, JSON.stringify({ producer: 'typescript', cases, queries }), 'utf8');
  console.log(`typescript: emitted ${cases.length} manifests -> ${path}`);
}

async function check(path) {
  const doc = JSON.parse(readFileSync(path, 'utf8'));
  const registry = new InMemoryManifestRegistry();

  for (const testCase of doc.cases) {
    const { index, origin } = testCase;

    const resolved = await verifyManifest(testCase.manifest, { origin, now: BASE + 200 });
    assert.deepEqual(resolvedOf(resolved), testCase.resolved, `case ${index}: resolved view differs`);
    assert.equal(envelopeDigest(testCase.manifest), testCase.digest, `case ${index}: digest differs`);

    // Re-signing with the producer's key must reproduce it exactly.
    const signer = createSigner(
      keyPairFromSecretKey(Uint8Array.from(Buffer.from(testCase.secretKeyHex, 'hex'))),
    );
    const payload = testCase.manifest.payload;
    const resigned = await issueManifest(signer, {
      name: payload.name,
      endpoints: payload.endpoints,
      capabilities: payload.capabilities,
      ...(payload.description === undefined ? {} : { description: payload.description }),
      ...(payload.domains === undefined ? {} : { domains: payload.domains }),
      ...(payload.delegation === undefined ? {} : { delegation: payload.delegation }),
      ...(payload.meta === undefined ? {} : { meta: payload.meta }),
      ...(payload.nbf === undefined ? {} : { nbf: payload.nbf }),
      exp: payload.exp,
      iat: testCase.manifest.iat,
    });
    assert.deepEqual(resigned, testCase.manifest, `case ${index}: re-signed manifest differs`);

    await registry.publish(testCase.manifest, { origin, now: BASE + 200 });
  }

  for (const entry of doc.queries) {
    const subjects = await queryRegistry(registry, entry.query);
    assert.deepEqual(
      subjects,
      entry.subjects,
      `registry query ${JSON.stringify(entry.query)} disagrees`,
    );
  }

  console.log(
    `typescript: verified ${doc.cases.length} manifests and ${doc.queries.length} registry queries from ${doc.producer} - all identical`,
  );
}

const [mode, target, count] = process.argv.slice(2);
if (mode === 'emit') await emit(target, count ? Number(count) : 60);
else if (mode === 'check') await check(target);
else throw new Error(`unknown mode ${mode}`);
