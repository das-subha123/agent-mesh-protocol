/**
 * ADD-TRUST-00 conformance suite for the TypeScript implementation.
 *
 * Vector-driven assertions run against `test-vectors/trust/`, shared with the
 * Python implementation. Ledger behaviour — deduplication, one-account-per-party,
 * regrading when a counterparty files — cannot be expressed as static vectors
 * and is exercised as unit tests below.
 */

import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createSigner, keyPairFromSecretKey, isAddError, type AddError } from '@agentmesh/core';

import {
  InMemoryAttestationLedger,
  gradeReceipt,
  issueAck,
  issueReceipt,
  responseDigest,
  scoreSubject,
  verifyReceipt,
  weightTrustedIssuers,
  wilsonLowerBound,
  type EvidenceGrade,
} from '../src/index.js';

const VECTOR_DIR = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
  '..',
  'test-vectors',
  'trust',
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
const NOW = BASE + 100;

const RECEIPTS = load<{
  identities: Record<string, { did: string; secretKeyHex: string }>;
  responseDigests: { name: string; body: string; digest: string }[];
  interaction: {
    invocation: unknown;
    invocationDigest: string;
    ack: unknown;
    ackDigest: string;
    response: string;
    responseDigest: string;
    clientReceipt: unknown;
    providerReceipt: unknown;
    providerDisputes: unknown;
    faultNoAck: unknown;
  };
}>('receipt.json');

const { identities, interaction } = RECEIPTS;
const signerFor = (label: string) =>
  createSigner(
    keyPairFromSecretKey(Uint8Array.from(Buffer.from(identities[label]!.secretKeyHex, 'hex'))),
  );

const client = signerFor('client');
const provider = signerFor('provider');
const stranger = signerFor('stranger');

// ---------------------------------------------------------------------------

describe('ADD-TRUST-00 §8.2 Wilson lower bound', () => {
  const { vectors, tolerance } = load<{
    tolerance: number;
    vectors: { name: string; successes: number; total: number; lowerBound: number }[];
  }>('wilson.json');

  for (const v of vectors) {
    it(`${v.successes}/${v.total} — ${v.name}`, () => {
      const actual = wilsonLowerBound(v.successes, v.total);
      assert.ok(
        Math.abs(actual - v.lowerBound) <= tolerance,
        `expected ${v.lowerBound}, got ${actual}`,
      );
    });
  }

  it('ranks a large perfect record above a small one', () => {
    // The property a naive success rate lacks: all three are 100%.
    assert.ok(wilsonLowerBound(1, 1) < wilsonLowerBound(10, 10));
    assert.ok(wilsonLowerBound(10, 10) < wilsonLowerBound(1000, 1000));
  });

  it('ranks 99 of 100 above 1 of 1', () => {
    assert.ok(wilsonLowerBound(99, 100) > wilsonLowerBound(1, 1));
  });

  it('never leaves the unit interval', () => {
    for (let n = 1; n <= 50; n += 1) {
      for (let s = 0; s <= n; s += 1) {
        const bound = wilsonLowerBound(s, n);
        assert.ok(bound >= 0 && bound <= 1, `out of range at ${s}/${n}: ${bound}`);
      }
    }
  });
});

describe('ADD-TRUST-00 §4.2 response digests', () => {
  for (const v of RECEIPTS.responseDigests) {
    it(`digests ${v.name}`, () => {
      assert.equal(responseDigest(v.body), v.digest);
    });
  }

  it('distinguishes different bodies', () => {
    assert.notEqual(responseDigest('a'), responseDigest('b'));
  });

  it('accepts bytes and text identically', () => {
    assert.equal(responseDigest('abc'), responseDigest(new TextEncoder().encode('abc')));
  });
});

describe('ADD-TRUST-00 §6 evidence grading', () => {
  const { vectors } = load<{
    vectors: {
      name: string;
      receipt: unknown;
      withInvocation: boolean;
      withAck: boolean;
      expectedGrade: EvidenceGrade;
      expectedRole?: string;
    }[];
  }>('grading.json');

  for (const v of vectors) {
    it(v.name, async () => {
      const verified = await verifyReceipt(v.receipt, { now: NOW });
      const graded = await gradeReceipt(verified, {
        ...(v.withInvocation ? { invocation: interaction.invocation } : {}),
        ...(v.withAck ? { ack: interaction.ack } : {}),
        now: NOW,
      });
      assert.equal(graded.grade, v.expectedGrade);
      if (v.expectedRole !== undefined) assert.equal(graded.role, v.expectedRole);
    });
  }
});

describe('ADD-TRUST-00 §6.1 grading rejects uncorroborated claims', () => {
  const { vectors, verifyAtUnixSeconds } = load<{
    verifyAtUnixSeconds: number;
    vectors: {
      name: string;
      receipt: unknown;
      withInvocation?: boolean;
      ack?: unknown;
      expectedError: string;
    }[];
  }>('receipt-invalid.json');

  for (const v of vectors) {
    it(`rejects ${v.name} with ${v.expectedError}`, async () => {
      const code = await expectCode(async () => {
        const verified = await verifyReceipt(v.receipt, { now: verifyAtUnixSeconds });
        await gradeReceipt(verified, {
          ...(v.withInvocation ? { invocation: interaction.invocation } : {}),
          ...(v.ack === undefined ? {} : { ack: v.ack }),
          now: verifyAtUnixSeconds,
        });
      }, v.name);
      assert.equal(code, v.expectedError);
    });
  }

  it('refuses to mint a self-attestation in the first place', async () => {
    const code = await expectCode(
      () =>
        issueReceipt(client, {
          sub: client.did,
          inv: interaction.invocationDigest,
          cmd: 'invoice/read',
          on: 'https://api.acme.test/invoices/42',
          outcome: 'success',
          iat: BASE + 12,
        }),
      'self-attest',
    );
    assert.equal(code, 'RECEIPT_SELF_ATTESTED');
  });
});

describe('ADD-TRUST-00 §6.2-§6.3 mutual agreement and dispute nullification', () => {
  const { vectors } = load<{
    vectors: {
      name: string;
      receipts: unknown[];
      expectedGrades: EvidenceGrade[];
      expectedDisputed: boolean;
    }[];
  }>('dispute.json');

  for (const v of vectors) {
    it(v.name, async () => {
      const ledger = new InMemoryAttestationLedger();
      for (const receipt of v.receipts) {
        await ledger.record(receipt, {
          invocation: interaction.invocation,
          ack: interaction.ack,
          now: NOW,
        });
      }
      const entries = await ledger.interaction(interaction.invocationDigest);
      assert.equal(entries.length, v.expectedGrades.length);
      for (const entry of entries) {
        assert.ok(
          v.expectedGrades.includes(entry.grade),
          `unexpected grade ${entry.grade}, wanted one of ${v.expectedGrades.join('/')}`,
        );
      }
      assert.equal(
        entries.some((e) => e.grade === 'disputed'),
        v.expectedDisputed,
      );
    });
  }
});

describe('ADD-TRUST-00 §8 scoring', () => {
  const { vectors } = load<{
    vectors: {
      name: string;
      receipts: unknown[];
      subject: string;
      trustedIssuers: string[];
      now: number;
      expected: {
        verdict: string;
        observations: number;
        disputed: number;
        successRate?: number;
        lowerBound?: number;
      };
    }[];
  }>('scoring.json');

  for (const v of vectors) {
    it(v.name, async () => {
      const ledger = new InMemoryAttestationLedger();
      for (const receipt of v.receipts) {
        await ledger.record(receipt, {
          invocation: interaction.invocation,
          ack: interaction.ack,
          now: v.now,
        });
      }

      const score = scoreSubject(
        v.subject,
        await ledger.about(v.subject),
        { issuerWeight: weightTrustedIssuers(v.trustedIssuers) },
        { now: v.now },
      );

      assert.equal(score.verdict, v.expected.verdict);
      assert.equal(score.observations, v.expected.observations);
      assert.equal(score.disputed, v.expected.disputed);
      if (v.expected.successRate !== undefined) {
        assert.equal(score.successRate, v.expected.successRate);
      }
      if (v.expected.lowerBound !== undefined) {
        assert.ok(Math.abs((score.lowerBound as number) - v.expected.lowerBound) < 1e-9);
      }
    });
  }

  it('requires an explicit issuer weighting policy', () => {
    assert.throws(
      () => scoreSubject('did:key:z6MkX', [], {} as never),
      (error: unknown) => isAddError(error) && error.code === 'SCORING_POLICY_REQUIRED',
    );
  });

  it('reports insufficient evidence rather than a low score for a newcomer', async () => {
    const score = scoreSubject('did:key:z6MkNewcomer', [], {
      issuerWeight: weightTrustedIssuers([client.did]),
    });
    // "We do not know" must be distinguishable from "we know they are bad".
    assert.equal(score.verdict, 'insufficient-evidence');
    assert.equal(score.lowerBound, undefined);
  });
});

// ---------------------------------------------------------------------------
// Ledger behaviour, which static vectors cannot express.
// ---------------------------------------------------------------------------

describe('ADD-TRUST-00 §7 ledger', () => {
  let ledger: InMemoryAttestationLedger;

  const context = { invocation: interaction.invocation, ack: interaction.ack, now: NOW };

  beforeEach(() => {
    ledger = new InMemoryAttestationLedger();
  });

  it('deduplicates a resubmitted receipt', async () => {
    await ledger.record(interaction.clientReceipt, context);
    await ledger.record(interaction.clientReceipt, context);
    await ledger.record(interaction.clientReceipt, context);

    const entries = await ledger.interaction(interaction.invocationDigest);
    assert.equal(entries.length, 1, 'resubmission must not inflate the record');
  });

  it('refuses a differing second receipt from the same party', async () => {
    await ledger.record(interaction.providerReceipt, context);
    const code = await expectCode(
      () => ledger.record(interaction.providerDisputes, context),
      'revised account',
    );
    assert.equal(code, 'RECEIPT_DUPLICATE_PARTY');
  });

  it('upgrades to mutual when the counterparty agrees', async () => {
    const first = await ledger.record(interaction.clientReceipt, context);
    assert.equal(first.grade, 'acknowledged');

    await ledger.record(interaction.providerReceipt, context);

    // Recording the counterparty must regrade the entry already stored.
    const entries = await ledger.interaction(interaction.invocationDigest);
    assert.ok(entries.every((e) => e.grade === 'mutual'));
  });

  it('nullifies both sides when accounts contradict', async () => {
    await ledger.record(interaction.clientReceipt, context);
    await ledger.record(interaction.providerDisputes, context);

    const entries = await ledger.interaction(interaction.invocationDigest);
    assert.ok(entries.every((e) => e.grade === 'disputed'));

    const score = scoreSubject(
      provider.did,
      await ledger.about(provider.did),
      { issuerWeight: () => 1 },
      { now: NOW },
    );
    assert.equal(score.verdict, 'insufficient-evidence');
    assert.equal(score.disputed, 1);
  });

  it('filters by ability and time window', async () => {
    await ledger.record(interaction.clientReceipt, context);

    assert.equal((await ledger.about(provider.did, { cmd: 'invoice/read' })).length, 1);
    assert.equal((await ledger.about(provider.did, { cmd: 'invoice/write' })).length, 0);
    assert.equal((await ledger.about(provider.did, { since: BASE })).length, 1);
    assert.equal((await ledger.about(provider.did, { since: BASE + 500 })).length, 0);
    assert.equal((await ledger.about(provider.did, { until: BASE })).length, 0);
  });

  it('rejects a forged receipt from a party to nothing', async () => {
    const forged = await issueReceipt(stranger, {
      sub: provider.did,
      inv: interaction.invocationDigest,
      cmd: 'invoice/read',
      on: 'https://api.acme.test/invoices/42',
      outcome: 'success',
      at: BASE + 12,
      iat: BASE + 12,
    });
    const code = await expectCode(() => ledger.record(forged, context), 'forged');
    assert.equal(code, 'RECEIPT_NOT_A_PARTY');
  });

  it('accepts a historical receipt without treating it as stale', async () => {
    // Receipts are records, not credentials: age is not invalidity.
    const entry = await ledger.record(interaction.clientReceipt, {
      ...context,
      now: BASE + 10_000_000,
    });
    assert.equal(entry.outcome, 'success');
  });
});

describe('ADD-TRUST-00 §3.1 acknowledgment timing', () => {
  it('an ack is issued before the outcome is known and says nothing about it', async () => {
    const ack = await issueAck(provider, {
      inv: interaction.invocationDigest,
      aud: client.did,
      at: BASE + 11,
      iat: BASE + 11,
    });

    // The payload carries no outcome field at all — by construction it cannot
    // be withheld selectively based on how the interaction went.
    assert.deepEqual(Object.keys(ack.payload).sort(), ['at', 'aud', 'inv']);
  });

  it('upgrades a fault attestation from assertion to evidence', async () => {
    const fault = await verifyReceipt(interaction.faultNoAck, { now: NOW });

    const withoutAck = await gradeReceipt(fault, { invocation: interaction.invocation, now: NOW });
    assert.equal(withoutAck.grade, 'bound');

    const withAck = await gradeReceipt(fault, {
      invocation: interaction.invocation,
      ack: interaction.ack,
      now: NOW,
    });
    // The provider's own signature proves it accepted, so the absence of a
    // completion becomes evidence rather than an unfalsifiable claim.
    assert.equal(withAck.grade, 'acknowledged');
  });
});
