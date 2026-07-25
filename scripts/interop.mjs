/**
 * Cross-language interop harness (TypeScript side).
 *
 * Usage:
 *   node scripts/interop.mjs emit  <out.json> [count]
 *   node scripts/interop.mjs check <in.json>
 *
 * See scripts/interop.py for the mirror image. `check` re-signs each payload
 * with the producer's seed, so a pass means the two implementations agree on
 * the exact signed bytes — not merely that each accepts the other's output.
 */

import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

import { canonicalize } from '../packages/core/dist/src/jcs.js';
import { generateKeyPair, keyPairFromSecretKey, createSigner } from '../packages/core/dist/src/keys.js';
import {
  signEnvelope,
  verifyEnvelope,
  envelopeDigest,
  envelopeSigningInput,
} from '../packages/core/dist/src/envelope.js';

const ALPHABET = [...('abzAZ09 _-/\\"\n\t' + 'ä€�\u{1F600}\u{10000}')];

/** Deterministic PRNG so a failure is reproducible. */
function makeRng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const pick = (rng, items) => items[Math.floor(rng() * items.length)];
const randInt = (rng, min, max) => min + Math.floor(rng() * (max - min + 1));

function randomString(rng) {
  let out = '';
  const length = randInt(rng, 0, 12);
  for (let i = 0; i < length; i += 1) out += pick(rng, ALPHABET);
  return out;
}

function randomValue(rng, depth = 0) {
  const kinds = ['null', 'bool', 'int', 'float', 'str'];
  if (depth < 3) kinds.push('list', 'dict');
  switch (pick(rng, kinds)) {
    case 'null':
      return null;
    case 'bool':
      return rng() < 0.5;
    case 'int':
      return randInt(rng, -1000000, 1000000);
    case 'float':
      return pick(rng, [rng() * 2e6 - 1e6, 0.1, -0, 1e-7, 1e21, 1e30, 2.5]);
    case 'str':
      return randomString(rng);
    case 'list': {
      const n = randInt(rng, 0, 4);
      return Array.from({ length: n }, () => randomValue(rng, depth + 1));
    }
    default: {
      const n = randInt(rng, 0, 4);
      const out = {};
      for (let i = 0; i < n; i += 1) out[randomString(rng)] = randomValue(rng, depth + 1);
      return out;
    }
  }
}

const unsignedOf = (signed) => ({
  add: signed.add,
  typ: signed.typ,
  iss: signed.iss,
  iat: signed.iat,
  payload: signed.payload,
});

async function emit(path, count) {
  const rng = makeRng(20260725);
  const cases = [];
  for (let index = 0; index < count; index += 1) {
    const keyPair = generateKeyPair();
    const typ = pick(rng, ['add/delegation', 'add/manifest', 'add/receipt', 'com.example/x']);
    const payload = randomValue(rng);
    const iat = randInt(rng, 0, 2000000000);
    const signed = await signEnvelope(createSigner(keyPair), typ, payload, { iat });
    cases.push({
      index,
      secretKeyHex: Buffer.from(keyPair.secretKey).toString('hex'),
      signed,
      canonical: canonicalize(unsignedOf(signed)),
      digest: envelopeDigest(signed),
      signingInputHex: Buffer.from(envelopeSigningInput(signed)).toString('hex'),
    });
  }
  writeFileSync(path, JSON.stringify({ producer: 'typescript', cases }), 'utf8');
  console.log(`typescript: emitted ${cases.length} envelopes -> ${path}`);
}

async function check(path) {
  const doc = JSON.parse(readFileSync(path, 'utf8'));
  for (const testCase of doc.cases) {
    const { signed, index } = testCase;

    // 1. The envelope the other implementation signed must verify here.
    const result = await verifyEnvelope(signed, { now: signed.iat + 5 });
    assert.equal(result.issuer, signed.iss, `case ${index}: issuer mismatch`);

    // 2. Both implementations must agree on the exact signed bytes.
    assert.equal(canonicalize(unsignedOf(signed)), testCase.canonical, `case ${index}: canonical form differs`);
    assert.equal(
      Buffer.from(envelopeSigningInput(signed)).toString('hex'),
      testCase.signingInputHex,
      `case ${index}: signing input differs`,
    );
    assert.equal(envelopeDigest(signed), testCase.digest, `case ${index}: digest differs`);

    // 3. Re-signing must reproduce the signature byte for byte.
    const signer = createSigner(keyPairFromSecretKey(Uint8Array.from(Buffer.from(testCase.secretKeyHex, 'hex'))));
    const resigned = await signEnvelope(signer, signed.typ, signed.payload, { iat: signed.iat });
    assert.deepEqual(resigned, signed, `case ${index}: re-signed envelope differs`);
  }
  console.log(`typescript: verified ${doc.cases.length} envelopes from ${doc.producer} - all identical`);
}

const [mode, target, count] = process.argv.slice(2);
if (mode === 'emit') await emit(target, count ? Number(count) : 100);
else if (mode === 'check') await check(target);
else throw new Error(`unknown mode ${mode}`);
