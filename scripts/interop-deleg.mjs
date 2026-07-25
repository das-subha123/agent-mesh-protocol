/**
 * Cross-language interop harness for ADD-DELEG (TypeScript side).
 *
 * Usage:
 *   node scripts/interop-deleg.mjs emit  <out.json> [count]
 *   node scripts/interop-deleg.mjs check <in.json>
 *
 * See scripts/interop-deleg.py for the mirror image.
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
  InMemoryConsumptionLedger,
  InMemoryNonceStore,
  argumentsDigest,
  budget,
  encodeToken,
  issueDelegation,
  issueInvocation,
  maxInvocations,
  verifyChain,
  verifyInvocation,
} from '../packages/delegation/dist/src/index.js';

// A narrowing ladder: each level must be permitted by the one above it.
const LADDER = [
  [['*'], '*'],
  [['svc/*'], 'https://ex.test/a/*'],
  [['svc/read'], 'https://ex.test/a/b/*'],
  [['svc/read'], 'https://ex.test/a/b/c'],
];
const TARGET_RESOURCE = 'https://ex.test/a/b/c';
const TARGET_COMMAND = 'svc/read';
const BASE = 1750000000;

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

function identity(label) {
  const keyPair = keyPairFromSecretKey(sha256(utf8ToBytes(`add-interop/${label}`)));
  return { signer: createSigner(keyPair), keyPair };
}

const grantOf = (grant) => ({
  chainId: grant.chainId,
  proof: grant.proof,
  subject: grant.subject,
  holder: grant.holder,
  can: [...grant.can],
  on: grant.on,
  nbf: grant.nbf,
  exp: grant.exp,
  caveats: grant.caveats,
  limits: {
    budgets: Object.fromEntries(grant.limits.budgets),
    maxInvocations: grant.limits.maxInvocations ?? null,
  },
});

async function emit(path, count) {
  const rng = makeRng(20260725);
  const cases = [];

  for (let index = 0; index < count; index += 1) {
    const depth = randInt(rng, 1, LADDER.length);
    const agents = Array.from({ length: depth + 1 }, (_, i) => identity(`${index}/agent/${i}`));
    const service = identity(`${index}/service`);

    const chain = [];
    for (let level = 0; level < depth; level += 1) {
      const [can, on] = LADDER[level];
      const caveats = [];
      if (rng() < 0.5) caveats.push(budget('USD', randInt(rng, 100, 100000)));
      if (rng() < 0.4) caveats.push(maxInvocations(randInt(rng, 1, 50)));

      chain.push(
        await issueDelegation(agents[level].signer, {
          aud: agents[level + 1].signer.did,
          can: [...can],
          on,
          iat: BASE + level,
          exp: BASE + 3600 - level * 10,
          ...(caveats.length > 0 ? { caveats } : {}),
        }),
      );
    }

    const holder = agents[depth].signer;
    const args = { n: index, note: 'cafe € \u{1F600}', nested: [1, null, true] };
    const invocation = await issueInvocation(holder, {
      aud: service.signer.did,
      cmd: TARGET_COMMAND,
      on: TARGET_RESOURCE,
      prf: envelopeDigest(chain[chain.length - 1]),
      args,
      iat: BASE + 100,
      ttlSeconds: 60,
    });

    const grant = await verifyChain(chain, {
      trustedRoots: [chain[0].iss],
      now: BASE + 110,
      ledger: new InMemoryConsumptionLedger(),
    });

    cases.push({
      index,
      secretKeysHex: agents.map((a) => Buffer.from(a.keyPair.secretKey).toString('hex')),
      serviceDid: service.signer.did,
      chain,
      invocation,
      arguments: args,
      argumentsDigest: argumentsDigest(args),
      chainToken: encodeToken(chain),
      invocationToken: encodeToken(invocation),
      grant: grantOf(grant),
    });
  }

  writeFileSync(path, JSON.stringify({ producer: 'typescript', cases }), 'utf8');
  console.log(`typescript: emitted ${cases.length} delegation cases -> ${path}`);
}

async function check(path) {
  const doc = JSON.parse(readFileSync(path, 'utf8'));

  for (const testCase of doc.cases) {
    const { index, chain } = testCase;

    const grant = await verifyChain(chain, {
      trustedRoots: [chain[0].iss],
      now: BASE + 110,
      ledger: new InMemoryConsumptionLedger(),
    });
    assert.deepEqual(grantOf(grant), testCase.grant, `case ${index}: effective grant differs`);

    // Token serialization must be byte-identical across implementations.
    assert.equal(encodeToken(chain), testCase.chainToken, `case ${index}: chain token differs`);
    assert.equal(
      encodeToken(testCase.invocation),
      testCase.invocationToken,
      `case ${index}: invocation token differs`,
    );
    assert.equal(
      argumentsDigest(testCase.arguments),
      testCase.argumentsDigest,
      `case ${index}: argument digest differs`,
    );

    // The invocation the other implementation signed must verify here,
    // including its proof-of-possession binding to the chain holder.
    const result = await verifyInvocation(testCase.invocation, chain, {
      selfDid: testCase.serviceDid,
      trustedRoots: [chain[0].iss],
      now: BASE + 110,
      args: testCase.arguments,
      nonceStore: new InMemoryNonceStore(),
      ledger: new InMemoryConsumptionLedger(),
    });
    assert.equal(result.holder, testCase.grant.holder, `case ${index}: invocation holder`);

    // Re-signing each link with the producer's key must reproduce it exactly.
    for (let level = 0; level < chain.length; level += 1) {
      const link = chain[level];
      const signer = createSigner(
        keyPairFromSecretKey(Uint8Array.from(Buffer.from(testCase.secretKeysHex[level], 'hex'))),
      );
      const resigned = await issueDelegation(signer, {
        aud: link.payload.aud,
        can: link.payload.can,
        on: link.payload.on,
        exp: link.payload.exp,
        iat: link.iat,
        nonce: link.payload.nonce ?? null,
        ...(link.payload.caveats === undefined ? {} : { caveats: link.payload.caveats }),
      });
      assert.deepEqual(resigned, link, `case ${index}: re-signed chain[${level}] differs`);
    }
  }

  console.log(
    `typescript: verified ${doc.cases.length} delegation cases from ${doc.producer} - all identical`,
  );
}

const [mode, target, count] = process.argv.slice(2);
if (mode === 'emit') await emit(target, count ? Number(count) : 60);
else if (mode === 'check') await check(target);
else throw new Error(`unknown mode ${mode}`);
