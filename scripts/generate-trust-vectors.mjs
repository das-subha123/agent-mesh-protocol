/**
 * Generates the normative test vectors in `test-vectors/trust/`.
 *
 * Expected values are hand-authored from ADD-TRUST-00 and asserted against the
 * TypeScript implementation. The Wilson bounds were computed by hand from the
 * formula in §8.2 before being checked here — a table generated from the code
 * would only restate whatever the code does, which for a statistical function
 * is exactly where an error would hide.
 */

import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { sha256 } from '@noble/hashes/sha2.js';

import {
  createSigner,
  envelopeDigest,
  keyPairFromSecretKey,
  signEnvelope,
  utf8ToBytes,
} from '../packages/core/dist/src/index.js';
import { issueDelegation, issueInvocation } from '../packages/delegation/dist/src/index.js';
import {
  InMemoryAttestationLedger,
  issueAck,
  issueReceipt,
  responseDigest,
  scoreSubject,
  verifyReceipt,
  gradeReceipt,
  weightTrustedIssuers,
  wilsonLowerBound,
} from '../packages/trust/dist/src/index.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OUT_DIR = join(ROOT, 'test-vectors', 'trust');
mkdirSync(OUT_DIR, { recursive: true });

function write(name, doc) {
  writeFileSync(join(OUT_DIR, name), `${JSON.stringify(doc, null, 2)}\n`, 'utf8');
  const count = doc.vectors?.length ?? Object.values(doc).filter(Array.isArray)[0]?.length ?? 0;
  console.log(`  wrote test-vectors/trust/${name}  (${count} vectors)`);
}

const header = (set, description) => ({
  vectorSet: `add-trust/${set}`,
  spec: 'ADD-TRUST-00',
  version: '0.1',
  description,
});

const identity = (label) => {
  const keyPair = keyPairFromSecretKey(sha256(utf8ToBytes(`add-trust-vector/${label}`)));
  return { label, keyPair, signer: createSigner(keyPair), did: keyPair.did };
};

const client = identity('client');
const provider = identity('provider');
const stranger = identity('stranger');
const owner = identity('owner');

const BASE = 1750000000;
const CMD = 'invoice/read';
const ON = 'https://api.acme.test/invoices/42';

// ---------------------------------------------------------------------------
// Wilson lower bound (§8.2) — hand-computed from the formula.
// ---------------------------------------------------------------------------
const wilsonVectors = [
  { name: 'no observations', successes: 0, total: 0, lowerBound: 0 },
  { name: 'zero of one', successes: 0, total: 1, lowerBound: 0 },
  {
    name: 'one of one is not evidence of perfection',
    successes: 1,
    total: 1,
    lowerBound: 0.206543291,
  },
  { name: 'one of two', successes: 1, total: 2, lowerBound: 0.094528655 },
  { name: 'five of ten', successes: 5, total: 10, lowerBound: 0.236589594 },
  { name: 'ten of ten', successes: 10, total: 10, lowerBound: 0.722459831 },
  { name: 'ninety-nine of one hundred', successes: 99, total: 100, lowerBound: 0.945512475 },
  {
    name: 'a thousand of a thousand outranks all of the above',
    successes: 1000,
    total: 1000,
    lowerBound: 0.996173101,
  },
];

const TOLERANCE = 1e-9;
for (const v of wilsonVectors) {
  const actual = wilsonLowerBound(v.successes, v.total);
  assert.ok(
    Math.abs(actual - v.lowerBound) <= TOLERANCE,
    `wilson ${v.successes}/${v.total}: expected ${v.lowerBound}, got ${actual}`,
  );
}

// The ordering property the bound exists to provide.
assert.ok(
  wilsonLowerBound(1, 1) < wilsonLowerBound(10, 10) &&
    wilsonLowerBound(10, 10) < wilsonLowerBound(1000, 1000),
  'more evidence behind a perfect record must rank higher',
);
assert.ok(
  wilsonLowerBound(99, 100) > wilsonLowerBound(1, 1),
  '99 of 100 must outrank 1 of 1, which a naive success rate would not do',
);

write(
  'wilson.json',
  Object.assign(
    header('wilson', 'Wilson score interval lower bound at z=1.96. Compare with tolerance 1e-9.'),
    { z: 1.96, tolerance: TOLERANCE, vectors: wilsonVectors },
  ),
);

// ---------------------------------------------------------------------------
// Response digests (§4.2)
// ---------------------------------------------------------------------------
const responseVectors = [
  { name: 'empty body', body: '', digest: responseDigest('') },
  { name: 'ascii body', body: '{"total":42}', digest: responseDigest('{"total":42}') },
  { name: 'unicode body', body: 'café € \u{1F600}', digest: responseDigest('café € \u{1F600}') },
];

assert.notEqual(responseVectors[0].digest, responseVectors[1].digest);
// Distinct domain tag: a response digest must never equal an argument digest.
const { argumentsDigest } = await import('../packages/delegation/dist/src/index.js');
assert.notEqual(responseDigest('null'), argumentsDigest(null), 'response and argument tags must differ');

// ---------------------------------------------------------------------------
// A real interaction: delegation -> invocation -> ack -> receipts
// ---------------------------------------------------------------------------
const rootDelegation = await issueDelegation(owner.signer, {
  aud: client.did,
  can: ['invoice/read'],
  on: 'https://api.acme.test/invoices/*',
  iat: BASE,
  exp: BASE + 3600,
  nonce: 'uAAECAwQFBgcICQoLDA0ODw',
});

const invocation = await issueInvocation(client.signer, {
  aud: provider.did,
  cmd: CMD,
  on: ON,
  prf: envelopeDigest(rootDelegation),
  nonce: 'uEBESExQVFhcYGRobHB0eHw',
  iat: BASE + 10,
  exp: BASE + 70,
});
const invDigest = envelopeDigest(invocation);

const ack = await issueAck(provider.signer, {
  inv: invDigest,
  aud: client.did,
  at: BASE + 11,
  iat: BASE + 11,
});
const ackDigest = envelopeDigest(ack);

const RESPONSE = '{"invoiceId":42,"total":1999}';
const RESPONSE_DIGEST = responseDigest(RESPONSE);

const clientReceipt = await issueReceipt(client.signer, {
  sub: provider.did,
  inv: invDigest,
  ack: ackDigest,
  cmd: CMD,
  on: ON,
  outcome: 'success',
  at: BASE + 12,
  latencyMs: 412,
  response: RESPONSE_DIGEST,
  settled: { currency: 'USD', amountMinor: 2 },
  chain: envelopeDigest(rootDelegation),
  iat: BASE + 12,
});

const providerReceipt = await issueReceipt(provider.signer, {
  sub: client.did,
  inv: invDigest,
  cmd: CMD,
  on: ON,
  outcome: 'success',
  at: BASE + 12,
  response: RESPONSE_DIGEST,
  iat: BASE + 12,
});

// A contradicting provider account of the same interaction.
const providerDisputes = await issueReceipt(provider.signer, {
  sub: client.did,
  inv: invDigest,
  cmd: CMD,
  on: ON,
  outcome: 'failure',
  at: BASE + 12,
  iat: BASE + 13,
});

// A unilateral fault attestation with no acknowledgment held.
const faultNoAck = await issueReceipt(client.signer, {
  sub: provider.did,
  inv: invDigest,
  cmd: CMD,
  on: ON,
  outcome: 'timeout',
  at: BASE + 80,
  iat: BASE + 80,
});

write(
  'receipt.json',
  Object.assign(
    header('receipt', 'A complete interaction: delegation, invocation, acknowledgment, and both parties’ receipts.'),
    {
      identities: Object.fromEntries(
        [client, provider, stranger, owner].map((id) => [
          id.label,
          { did: id.did, secretKeyHex: Buffer.from(id.keyPair.secretKey).toString('hex') },
        ]),
      ),
      responseDigests: responseVectors,
      interaction: {
        delegation: rootDelegation,
        invocation,
        invocationDigest: invDigest,
        ack,
        ackDigest,
        response: RESPONSE,
        responseDigest: RESPONSE_DIGEST,
        clientReceipt,
        clientReceiptDigest: envelopeDigest(clientReceipt),
        providerReceipt,
        providerReceiptDigest: envelopeDigest(providerReceipt),
        providerDisputes,
        faultNoAck,
      },
    },
  ),
);

// ---------------------------------------------------------------------------
// Evidence grading (§6)
// ---------------------------------------------------------------------------
const gradingVectors = [
  {
    name: 'no invocation supplied: nothing has been checked',
    receipt: clientReceipt,
    withInvocation: false,
    withAck: false,
    expectedGrade: 'unattested',
  },
  {
    name: 'invocation supplied: the issuer provably addressed this provider',
    receipt: clientReceipt,
    withInvocation: true,
    withAck: false,
    expectedGrade: 'bound',
    expectedRole: 'client',
  },
  {
    name: 'acknowledgment supplied: the subject confirmed the interaction',
    receipt: clientReceipt,
    withInvocation: true,
    withAck: true,
    expectedGrade: 'acknowledged',
    expectedRole: 'client',
  },
  {
    // Symmetric to the ack case: the subject here is the client, and the client
    // signed the invocation, so the subject's own signature attests it.
    name: 'a provider receipt is acknowledged by the client’s own invocation',
    receipt: providerReceipt,
    withInvocation: true,
    withAck: false,
    expectedGrade: 'acknowledged',
    expectedRole: 'provider',
  },
  {
    name: 'a fault attestation binds even though the provider never completed',
    receipt: faultNoAck,
    withInvocation: true,
    withAck: false,
    expectedGrade: 'bound',
    expectedRole: 'client',
  },
];

for (const v of gradingVectors) {
  const verified = await verifyReceipt(v.receipt, { now: BASE + 100 });
  const graded = await gradeReceipt(verified, {
    ...(v.withInvocation ? { invocation } : {}),
    ...(v.withAck ? { ack } : {}),
    now: BASE + 100,
  });
  assert.equal(graded.grade, v.expectedGrade, `grading: ${v.name}`);
  if (v.expectedRole !== undefined) {
    assert.equal(graded.role, v.expectedRole, `grading role: ${v.name}`);
  }
}

write(
  'grading.json',
  Object.assign(
    header('grading', 'Evidence grades. Supplying the invocation and the subject’s acknowledgment is what raises a receipt above "someone signed a claim".'),
    { vectors: gradingVectors },
  ),
);

// ---------------------------------------------------------------------------
// Invalid receipts (§4, §6.1, §10)
// ---------------------------------------------------------------------------
const signRaw = (signer, typ, payload, iat = BASE + 12) => signEnvelope(signer, typ, payload, { iat });

const validReceiptPayload = {
  sub: provider.did,
  inv: invDigest,
  cmd: CMD,
  on: ON,
  outcome: 'success',
  at: BASE + 12,
};

const selfAttested = await signRaw(client.signer, 'add/receipt', {
  ...validReceiptPayload,
  sub: client.did,
});

// Signed by a party to nothing: the classic forged review.
const strangerReceipt = await issueReceipt(stranger.signer, {
  sub: provider.did,
  inv: invDigest,
  cmd: CMD,
  on: ON,
  outcome: 'success',
  at: BASE + 12,
  iat: BASE + 12,
});

const wrongSubject = await issueReceipt(client.signer, {
  sub: stranger.did,
  inv: invDigest,
  cmd: CMD,
  on: ON,
  outcome: 'success',
  at: BASE + 12,
  iat: BASE + 12,
});

const wrongScope = await issueReceipt(client.signer, {
  sub: provider.did,
  inv: invDigest,
  cmd: 'invoice/write',
  on: ON,
  outcome: 'success',
  at: BASE + 12,
  iat: BASE + 12,
});

const wrongInvocation = await issueReceipt(client.signer, {
  sub: provider.did,
  inv: 'uAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  cmd: CMD,
  on: ON,
  outcome: 'success',
  at: BASE + 12,
  iat: BASE + 12,
});

const badOutcome = await signRaw(client.signer, 'add/receipt', {
  ...validReceiptPayload,
  outcome: 'excellent',
});
const unknownMember = await signRaw(client.signer, 'add/receipt', {
  ...validReceiptPayload,
  stars: 5,
});
const wildcardCmd = await signRaw(client.signer, 'add/receipt', {
  ...validReceiptPayload,
  cmd: 'invoice/*',
});
const badSettled = await signRaw(client.signer, 'add/receipt', {
  ...validReceiptPayload,
  settled: { currency: 'usd', amountMinor: 1 },
});

// An acknowledgment signed by someone who was not the subject.
const strangerAck = await issueAck(stranger.signer, {
  inv: invDigest,
  aud: client.did,
  at: BASE + 11,
  iat: BASE + 11,
});

const invalidVectors = [
  {
    name: 'self-attestation is structurally meaningless',
    receipt: selfAttested,
    expectedError: 'RECEIPT_SELF_ATTESTED',
  },
  { name: 'unknown payload member', receipt: unknownMember, expectedError: 'RECEIPT_MALFORMED' },
  { name: 'outcome outside the enum', receipt: badOutcome, expectedError: 'RECEIPT_MALFORMED' },
  { name: 'wildcard command', receipt: wildcardCmd, expectedError: 'RECEIPT_MALFORMED' },
  { name: 'lowercase settlement currency', receipt: badSettled, expectedError: 'RECEIPT_MALFORMED' },
  {
    name: 'issuer was never a party: the forged review',
    receipt: strangerReceipt,
    withInvocation: true,
    expectedError: 'RECEIPT_NOT_A_PARTY',
  },
  {
    name: 'subject is not the opposing party',
    receipt: wrongSubject,
    withInvocation: true,
    expectedError: 'RECEIPT_SUBJECT_MISMATCH',
  },
  {
    name: 'scope differs from what was invoked',
    receipt: wrongScope,
    withInvocation: true,
    expectedError: 'RECEIPT_SCOPE_MISMATCH',
  },
  {
    name: 'receipt names a different invocation',
    receipt: wrongInvocation,
    withInvocation: true,
    expectedError: 'RECEIPT_INVOCATION_MISMATCH',
  },
  {
    name: 'acknowledgment not signed by the subject',
    receipt: clientReceipt,
    withInvocation: true,
    ack: strangerAck,
    expectedError: 'ACK_MISMATCH',
  },
];

for (const v of invalidVectors) {
  let code;
  try {
    const verified = await verifyReceipt(v.receipt, { now: BASE + 100 });
    await gradeReceipt(verified, {
      ...(v.withInvocation ? { invocation } : {}),
      ...(v.ack === undefined ? {} : { ack: v.ack }),
      now: BASE + 100,
    });
  } catch (error) {
    code = error.code;
  }
  assert.equal(code, v.expectedError, `invalid receipt: ${v.name}`);
}

write(
  'receipt-invalid.json',
  Object.assign(
    header('receipt-invalid', 'Receipts a conformant implementation MUST reject, with the code it MUST report. Verified at now=1750000100.'),
    { verifyAtUnixSeconds: BASE + 100, vectors: invalidVectors },
  ),
);

// ---------------------------------------------------------------------------
// Mutual agreement and dispute nullification (§6.2, §6.3)
// ---------------------------------------------------------------------------
async function ledgerWith(receipts) {
  const ledger = new InMemoryAttestationLedger();
  for (const receipt of receipts) {
    await ledger.record(receipt, { invocation, ack, now: BASE + 100 });
  }
  return ledger;
}

const mutualLedger = await ledgerWith([clientReceipt, providerReceipt]);
const mutualEntries = await mutualLedger.interaction(invDigest);
assert.equal(mutualEntries.length, 2);
assert.ok(mutualEntries.every((e) => e.grade === 'mutual'), 'agreeing opposing receipts are mutual');

const disputedLedger = await ledgerWith([clientReceipt, providerDisputes]);
const disputedEntries = await disputedLedger.interaction(invDigest);
assert.ok(disputedEntries.every((e) => e.grade === 'disputed'), 'contradicting receipts are disputed');

write(
  'dispute.json',
  Object.assign(
    header('dispute', 'Mutual agreement upgrades both receipts; contradiction nullifies both. Record each receipt with the invocation and acknowledgment supplied.'),
    {
      vectors: [
        {
          name: 'agreeing opposing receipts become mutual',
          receipts: [clientReceipt, providerReceipt],
          expectedGrades: ['mutual', 'mutual'],
          expectedDisputed: false,
        },
        {
          name: 'contradicting outcomes nullify both receipts',
          receipts: [clientReceipt, providerDisputes],
          expectedGrades: ['disputed', 'disputed'],
          expectedDisputed: true,
        },
      ],
    },
  ),
);

// ---------------------------------------------------------------------------
// Scoring (§8) — informative, but pinned so ports agree.
// ---------------------------------------------------------------------------
const scoringLedger = await ledgerWith([clientReceipt, providerReceipt]);
const trustedPolicy = { issuerWeight: weightTrustedIssuers([client.did]) };
const untrustedPolicy = { issuerWeight: () => 0 };

const trustedScore = scoreSubject(
  provider.did,
  await scoringLedger.about(provider.did),
  trustedPolicy,
  { now: BASE + 100 },
);
assert.equal(trustedScore.verdict, 'scored');
assert.equal(trustedScore.observations, 1);
assert.ok(Math.abs(trustedScore.lowerBound - 0.206543291) < TOLERANCE);

const untrustedScore = scoreSubject(
  provider.did,
  await scoringLedger.about(provider.did),
  untrustedPolicy,
  { now: BASE + 100 },
);
assert.equal(
  untrustedScore.verdict,
  'insufficient-evidence',
  'weighting every issuer at zero must yield no score, not a bad one',
);

const disputedScore = scoreSubject(
  provider.did,
  await disputedLedger.about(provider.did),
  trustedPolicy,
  { now: BASE + 100 },
);
assert.equal(disputedScore.verdict, 'insufficient-evidence', 'a disputed interaction counts for no one');
assert.equal(disputedScore.disputed, 1);

write(
  'scoring.json',
  Object.assign(
    header('scoring', 'Reference scoring outcomes. Section 8 is informative; these values pin the reference arithmetic so ports can be checked against it.'),
    {
      vectors: [
        {
          name: 'a single acknowledged success from a trusted issuer',
          receipts: [clientReceipt, providerReceipt],
          subject: provider.did,
          trustedIssuers: [client.did],
          now: BASE + 100,
          expected: {
            verdict: 'scored',
            observations: 1,
            disputed: 0,
            successRate: 1,
            lowerBound: 0.206543291,
          },
        },
        {
          name: 'the same evidence from issuers the observer does not trust',
          receipts: [clientReceipt, providerReceipt],
          subject: provider.did,
          trustedIssuers: [],
          now: BASE + 100,
          expected: { verdict: 'insufficient-evidence', observations: 0, disputed: 0 },
        },
        {
          name: 'a disputed interaction counts for no one',
          receipts: [clientReceipt, providerDisputes],
          subject: provider.did,
          trustedIssuers: [client.did],
          now: BASE + 100,
          expected: { verdict: 'insufficient-evidence', observations: 0, disputed: 1 },
        },
      ],
    },
  ),
);

console.log('\nAll trust vectors generated and cross-validated.');
