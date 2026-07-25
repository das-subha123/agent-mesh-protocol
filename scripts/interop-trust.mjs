/**
 * Cross-language interop harness for ADD-TRUST (TypeScript side).
 *
 * Usage:
 *   node scripts/interop-trust.mjs emit  <out.json> [count]
 *   node scripts/interop-trust.mjs check <in.json>
 *
 * See scripts/interop-trust.py for the mirror image.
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
import { issueDelegation, issueInvocation } from '../packages/delegation/dist/src/index.js';
import {
  InMemoryAttestationLedger,
  gradeReceipt,
  issueAck,
  issueReceipt,
  responseDigest,
  scoreSubject,
  verifyReceipt,
  weightTrustedIssuers,
} from '../packages/trust/dist/src/index.js';

const BASE = 1750000000;
const CMD = 'svc/read';
const RESOURCE = 'https://ex.test/a/b/c';
const OUTCOMES = ['success', 'success', 'success', 'failure', 'timeout', 'refused', 'invalid'];
const TOLERANCE = 1e-12;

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
  const keyPair = keyPairFromSecretKey(sha256(utf8ToBytes(`add-trust-interop/${label}`)));
  return { signer: createSigner(keyPair), keyPair };
}

async function emit(path, count) {
  const rng = makeRng(20260725);
  const cases = [];

  for (let index = 0; index < count; index += 1) {
    const owner = identity(`${index}/owner`);
    const client = identity(`${index}/client`);
    const provider = identity(`${index}/provider`);

    const delegation = await issueDelegation(owner.signer, {
      aud: client.signer.did,
      can: [CMD],
      on: 'https://ex.test/a/b/*',
      iat: BASE,
      exp: BASE + 3600,
      nonce: null,
    });
    const invocation = await issueInvocation(client.signer, {
      aud: provider.signer.did,
      cmd: CMD,
      on: RESOURCE,
      prf: envelopeDigest(delegation),
      nonce: 'uEBESExQVFhcYGRobHB0eHw',
      iat: BASE + 10,
      exp: BASE + 70,
    });
    const invDigest = envelopeDigest(invocation);

    const hasAck = rng() < 0.75;
    const ack = hasAck
      ? await issueAck(provider.signer, {
          inv: invDigest,
          aud: client.signer.did,
          at: BASE + 11,
          iat: BASE + 11,
        })
      : null;

    const body = `{"n":${index},"note":"café € 😀"}`;
    const digest = responseDigest(body);
    const outcome = pick(rng, OUTCOMES);

    const settled = rng() < 0.5 ? { currency: 'USD', amountMinor: randInt(rng, 0, 500) } : undefined;

    const clientReceipt = await issueReceipt(client.signer, {
      sub: provider.signer.did,
      inv: invDigest,
      ...(ack === null ? {} : { ack: envelopeDigest(ack) }),
      cmd: CMD,
      on: RESOURCE,
      outcome,
      at: BASE + 12,
      latencyMs: randInt(rng, 1, 5000),
      ...(outcome === 'success' ? { response: digest } : {}),
      ...(settled === undefined ? {} : { settled }),
      chain: envelopeDigest(delegation),
      iat: BASE + 12,
    });

    const providerAgrees = rng() < 0.7;
    const providerOutcome = providerAgrees
      ? outcome
      : outcome !== 'failure'
        ? 'failure'
        : 'success';
    const providerReceipt = await issueReceipt(provider.signer, {
      sub: client.signer.did,
      inv: invDigest,
      cmd: CMD,
      on: RESOURCE,
      outcome: providerOutcome,
      at: BASE + 12,
      ...(providerAgrees && outcome === 'success' ? { response: digest } : {}),
      iat: BASE + 13,
    });

    const ledger = new InMemoryAttestationLedger();
    for (const receipt of [clientReceipt, providerReceipt]) {
      await ledger.record(receipt, {
        invocation,
        ...(ack === null ? {} : { ack }),
        now: BASE + 100,
      });
    }

    const entries = await ledger.interaction(invDigest);
    const score = scoreSubject(
      provider.signer.did,
      await ledger.about(provider.signer.did),
      { issuerWeight: weightTrustedIssuers([client.signer.did]) },
      { now: BASE + 100 },
    );

    cases.push({
      index,
      secretKeys: {
        client: Buffer.from(client.keyPair.secretKey).toString('hex'),
        provider: Buffer.from(provider.keyPair.secretKey).toString('hex'),
      },
      invocation,
      invocationDigest: invDigest,
      ack,
      responseBody: body,
      responseDigest: digest,
      clientReceipt,
      providerReceipt,
      grades: Object.fromEntries(entries.map((e) => [e.digest, e.grade])),
      score: {
        verdict: score.verdict,
        observations: score.observations,
        disputed: score.disputed,
        refused: score.refused,
        weightedTotal: score.weightedTotal,
        lowerBound: score.lowerBound ?? null,
      },
    });
  }

  writeFileSync(path, JSON.stringify({ producer: 'typescript', cases }), 'utf8');
  console.log(`typescript: emitted ${cases.length} trust interactions -> ${path}`);
}

async function check(path) {
  const doc = JSON.parse(readFileSync(path, 'utf8'));

  for (const testCase of doc.cases) {
    const { index, invocation, ack } = testCase;
    const context = { invocation, ...(ack === null ? {} : { ack }), now: BASE + 100 };

    assert.equal(
      responseDigest(testCase.responseBody),
      testCase.responseDigest,
      `case ${index}: response digest differs`,
    );

    // Individual grading must agree before any aggregation is compared.
    for (const key of ['clientReceipt', 'providerReceipt']) {
      const verified = await verifyReceipt(testCase[key], { now: BASE + 100 });
      await gradeReceipt(verified, context);
    }

    const ledger = new InMemoryAttestationLedger();
    for (const key of ['clientReceipt', 'providerReceipt']) {
      await ledger.record(testCase[key], context);
    }

    const entries = await ledger.interaction(testCase.invocationDigest);
    const grades = Object.fromEntries(entries.map((e) => [e.digest, e.grade]));
    assert.deepEqual(grades, testCase.grades, `case ${index}: grades differ`);

    const providerDid = (await verifyReceipt(testCase.clientReceipt, { now: BASE + 100 })).payload.sub;
    const clientDid = (await verifyReceipt(testCase.providerReceipt, { now: BASE + 100 })).payload.sub;

    const score = scoreSubject(
      providerDid,
      await ledger.about(providerDid),
      { issuerWeight: weightTrustedIssuers([clientDid]) },
      { now: BASE + 100 },
    );
    const expected = testCase.score;
    assert.equal(score.verdict, expected.verdict, `case ${index}: verdict`);
    assert.equal(score.observations, expected.observations, `case ${index}: observations`);
    assert.equal(score.disputed, expected.disputed, `case ${index}: disputed`);
    assert.equal(score.refused, expected.refused, `case ${index}: refused`);
    assert.ok(
      Math.abs(score.weightedTotal - expected.weightedTotal) < TOLERANCE,
      `case ${index}: weightedTotal`,
    );
    if (expected.lowerBound === null) {
      assert.equal(score.lowerBound, undefined, `case ${index}: lowerBound should be absent`);
    } else {
      assert.ok(
        Math.abs(score.lowerBound - expected.lowerBound) < TOLERANCE,
        `case ${index}: lowerBound ${score.lowerBound} vs ${expected.lowerBound}`,
      );
    }

    // Re-signing must reproduce each receipt byte for byte.
    const signer = createSigner(
      keyPairFromSecretKey(Uint8Array.from(Buffer.from(testCase.secretKeys.client, 'hex'))),
    );
    const payload = testCase.clientReceipt.payload;
    const resigned = await issueReceipt(signer, {
      sub: payload.sub,
      inv: payload.inv,
      ...(payload.ack === undefined ? {} : { ack: payload.ack }),
      cmd: payload.cmd,
      on: payload.on,
      outcome: payload.outcome,
      at: payload.at,
      ...(payload.latencyMs === undefined ? {} : { latencyMs: payload.latencyMs }),
      ...(payload.response === undefined ? {} : { response: payload.response }),
      ...(payload.settled === undefined ? {} : { settled: payload.settled }),
      ...(payload.chain === undefined ? {} : { chain: payload.chain }),
      iat: testCase.clientReceipt.iat,
    });
    assert.deepEqual(resigned, testCase.clientReceipt, `case ${index}: re-signed receipt differs`);
  }

  console.log(
    `typescript: verified ${doc.cases.length} trust interactions from ${doc.producer} - grades, scores, and bytes all identical`,
  );
}

const [mode, target, count] = process.argv.slice(2);
if (mode === 'emit') await emit(target, count ? Number(count) : 60);
else if (mode === 'check') await check(target);
else throw new Error(`unknown mode ${mode}`);
