/**
 * ADD-DELEG-00 conformance suite for the TypeScript implementation.
 *
 * Vector-driven assertions run against `test-vectors/deleg/`, shared with the
 * Python implementation. The stateful behaviors — replay rejection, budget
 * exhaustion, invocation counting — cannot be expressed as static vectors and
 * are exercised as unit tests below.
 */

import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  createSigner,
  envelopeDigest,
  keyPairFromSecretKey,
  isAddError,
  type AddError,
} from '@agentmesh/core';

import {
  argumentsDigest,
  attenuateDelegation,
  budget,
  decodeToken,
  DEFAULT_CAVEAT_REGISTRY,
  effectiveCaveats,
  encodeToken,
  extractLimits,
  InMemoryConsumptionLedger,
  InMemoryNonceStore,
  issueDelegation,
  issueInvocation,
  maxInvocations,
  permitsAbility,
  permitsResource,
  verifyChain,
  verifyChainToken,
  verifyInvocation,
  type Caveat,
} from '../src/index.js';

const VECTOR_DIR = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
  '..',
  'test-vectors',
  'deleg',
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

// ---------------------------------------------------------------------------

describe('ADD-DELEG-00 §3.1 ability matching', () => {
  const { abilities } = load<{
    abilities: { granted: string; requested: string; permits: boolean; note?: string }[];
  }>('matching.json');

  for (const v of abilities) {
    const label = `${JSON.stringify(v.granted)} ${v.permits ? 'permits' : 'does not permit'} ${JSON.stringify(v.requested)}`;
    it(v.note ? `${label} — ${v.note}` : label, () => {
      assert.equal(permitsAbility(v.granted, v.requested), v.permits);
    });
  }
});

describe('ADD-DELEG-00 §4.1 resource matching', () => {
  const { resources } = load<{
    resources: { granted: string; requested: string; permits: boolean; note?: string }[];
  }>('matching.json');

  for (const v of resources) {
    const label = `${JSON.stringify(v.granted)} ${v.permits ? 'permits' : 'does not permit'} ${JSON.stringify(v.requested)}`;
    it(v.note ? `${label} — ${v.note}` : label, () => {
      assert.equal(permitsResource(v.granted, v.requested), v.permits);
    });
  }
});

describe('ADD-DELEG-00 §5.2 caveat accumulation', () => {
  const { vectors } = load<{
    vectors: {
      name: string;
      perLink: Caveat[][];
      effective: Caveat[];
      limits: { budgets: Record<string, number>; maxInvocations: number | null };
    }[];
  }>('caveats.json');

  for (const v of vectors) {
    it(v.name, () => {
      const effective = effectiveCaveats(v.perLink, DEFAULT_CAVEAT_REGISTRY);
      assert.deepEqual(effective, v.effective);

      const limits = extractLimits(effective);
      assert.deepEqual(Object.fromEntries(limits.budgets), v.limits.budgets);
      assert.equal(limits.maxInvocations ?? null, v.limits.maxInvocations);
    });
  }
});

describe('ADD-DELEG-00 §7 chain verification', () => {
  interface ChainVector {
    name: string;
    chain: unknown[];
    options: { trustedRoots: string[]; now: number; ability?: string; resource?: string };
    token: string;
    expectedGrant: {
      chainId: string;
      proof: string;
      subject: string;
      holder: string;
      can: string[];
      on: string;
      nbf: number;
      exp: number;
      caveats: Caveat[];
      limits: { budgets: Record<string, number>; maxInvocations: number | null };
    };
  }
  const { vectors } = load<{ vectors: ChainVector[] }>('chain.json');

  for (const v of vectors) {
    it(`yields the expected grant for ${v.name}`, async () => {
      const grant = await verifyChain(v.chain, {
        ...v.options,
        ledger: new InMemoryConsumptionLedger(),
      });

      assert.equal(grant.chainId, v.expectedGrant.chainId);
      assert.equal(grant.proof, v.expectedGrant.proof);
      assert.equal(grant.subject, v.expectedGrant.subject);
      assert.equal(grant.holder, v.expectedGrant.holder);
      assert.deepEqual([...grant.can], v.expectedGrant.can);
      assert.equal(grant.on, v.expectedGrant.on);
      assert.equal(grant.nbf, v.expectedGrant.nbf);
      assert.equal(grant.exp, v.expectedGrant.exp);
      assert.deepEqual(grant.caveats, v.expectedGrant.caveats);
      assert.deepEqual(Object.fromEntries(grant.limits.budgets), v.expectedGrant.limits.budgets);
      assert.equal(grant.limits.maxInvocations ?? null, v.expectedGrant.limits.maxInvocations);
    });

    it(`verifies ${v.name} through its token form`, async () => {
      const grant = await verifyChainToken(v.token, {
        ...v.options,
        ledger: new InMemoryConsumptionLedger(),
      });
      assert.equal(grant.proof, v.expectedGrant.proof);
    });
  }
});

describe('ADD-DELEG-00 §7 chain verification rejects invalid chains', () => {
  const { vectors } = load<{
    vectors: {
      name: string;
      chain: unknown;
      options: { trustedRoots: string[]; now: number; ability?: string; resource?: string };
      withoutLedger?: boolean;
      expectedError: string;
    }[];
  }>('chain-invalid.json');

  for (const v of vectors) {
    it(`rejects ${v.name} with ${v.expectedError}`, async () => {
      const code = await expectCode(
        () =>
          verifyChain(v.chain, {
            ...v.options,
            ledger: v.withoutLedger ? undefined : new InMemoryConsumptionLedger(),
          }),
        v.name,
      );
      assert.equal(code, v.expectedError);
    });
  }
});

describe('ADD-DELEG-00 §6.2 token serialization', () => {
  const { vectors, invalid } = load<{
    vectors: { name: string; value: unknown; token: string }[];
    invalid: { name: string; token: string; expectedError: string }[];
  }>('token.json');

  for (const v of vectors) {
    it(`encodes ${v.name}`, () => {
      assert.equal(encodeToken(v.value), v.token);
    });
    it(`round-trips ${v.name}`, () => {
      assert.deepEqual(decodeToken(v.token), v.value);
    });
  }

  for (const v of invalid) {
    it(`rejects ${v.name}`, async () => {
      const code = await expectCode(async () => decodeToken(v.token), v.name);
      assert.equal(code, v.expectedError);
    });
  }

  it('enforces the size cap before decoding', async () => {
    const oversized = `add1.${'A'.repeat(9000)}`;
    const code = await expectCode(async () => decodeToken(oversized), 'oversized');
    assert.equal(code, 'DELEGATION_MALFORMED');
  });
});

describe('ADD-DELEG-00 §8.1 argument digests', () => {
  const { argumentsDigests } = load<{
    argumentsDigests: { name: string; arguments: unknown; digest: string }[];
  }>('invocation.json');

  for (const v of argumentsDigests) {
    it(`digests ${v.name}`, () => {
      assert.equal(argumentsDigest(v.arguments), v.digest);
    });
  }

  it('is independent of key order', () => {
    assert.equal(argumentsDigest({ a: 1, b: 2 }), argumentsDigest({ b: 2, a: 1 }));
  });

  it('distinguishes different arguments', () => {
    assert.notEqual(argumentsDigest({ id: 1 }), argumentsDigest({ id: 2 }));
  });
});

describe('ADD-DELEG-00 §8.2 invocation verification', () => {
  const { vectors } = load<{
    vectors: {
      name: string;
      invocation: unknown;
      chain: unknown[];
      arguments: unknown;
      options: { selfDid: string; trustedRoots: string[]; now: number };
      expected: { holder: string; cmd: string; on: string };
    }[];
  }>('invocation.json');

  for (const v of vectors) {
    it(v.name, async () => {
      const result = await verifyInvocation(v.invocation, v.chain, {
        ...v.options,
        args: v.arguments,
        nonceStore: new InMemoryNonceStore(),
        ledger: new InMemoryConsumptionLedger(),
      });
      assert.equal(result.holder, v.expected.holder);
      assert.equal(result.cmd, v.expected.cmd);
      assert.equal(result.on, v.expected.on);
    });
  }
});

// ---------------------------------------------------------------------------
// Stateful and mint-time behavior, which static vectors cannot express.
// ---------------------------------------------------------------------------

const { identities } = load<{
  identities: Record<string, { did: string; secretKeyHex: string }>;
}>('chain.json');

const signerFor = (label: string) =>
  createSigner(
    keyPairFromSecretKey(Uint8Array.from(Buffer.from(identities[label]!.secretKeyHex, 'hex'))),
  );

const owner = signerFor('owner');
const agentA = signerFor('agent-a');
const agentB = signerFor('agent-b');
const service = signerFor('service');
const stranger = signerFor('stranger');

const BASE = 1750000000;
const RESOURCE = 'https://api.example.com/invoices/*';

async function rootGrant(caveats: Caveat[] = []) {
  return issueDelegation(owner, {
    aud: agentA.did,
    can: ['invoice/read', 'invoice/list'],
    on: RESOURCE,
    iat: BASE,
    exp: BASE + 3600,
    caveats,
  });
}

/** A single root grant reused by the mint-time tests below. */
const rootDelegationCache = await rootGrant();

describe('ADD-DELEG-00 attenuation at mint time', () => {
  it('extends a chain when the signer is the parent audience', async () => {
    const chain = await attenuateDelegation(agentA, [await rootGrant()], {
      aud: agentB.did,
      can: ['invoice/read'],
      on: 'https://api.example.com/invoices/42',
      iat: BASE + 10,
      ttlSeconds: 600,
    });
    assert.equal(chain.length, 2);

    const grant = await verifyChain(chain, { trustedRoots: [owner.did], now: BASE + 20 });
    assert.equal(grant.holder, agentB.did);
    assert.deepEqual([...grant.can], ['invoice/read']);
  });

  it('refuses to widen abilities, naming the offending ability', async () => {
    const code = await expectCode(
      () =>
        attenuateDelegation(agentA, [rootDelegationCache], {
          aud: agentB.did,
          can: ['invoice/delete'],
          on: 'https://api.example.com/invoices/42',
          iat: BASE + 10,
          ttlSeconds: 600,
        }),
      'widen ability',
    );
    assert.equal(code, 'DELEGATION_ESCALATION');
  });

  it('refuses to widen resources', async () => {
    const code = await expectCode(
      () =>
        attenuateDelegation(agentA, [rootDelegationCache], {
          aud: agentB.did,
          can: ['invoice/read'],
          on: 'https://api.example.com/payroll/1',
          iat: BASE + 10,
          ttlSeconds: 600,
        }),
      'widen resource',
    );
    assert.equal(code, 'DELEGATION_ESCALATION');
  });

  it('refuses attenuation by anyone but the parent audience', async () => {
    const code = await expectCode(
      () =>
        attenuateDelegation(stranger, [rootDelegationCache], {
          aud: agentB.did,
          can: ['invoice/read'],
          on: 'https://api.example.com/invoices/42',
          iat: BASE + 10,
          ttlSeconds: 600,
        }),
      'wrong signer',
    );
    assert.equal(code, 'DELEGATION_CHAIN_BROKEN');
  });

  it('requires exactly one of exp or ttlSeconds', async () => {
    for (const extra of [{}, { exp: BASE + 60, ttlSeconds: 60 }]) {
      const code = await expectCode(
        () =>
          issueDelegation(owner, {
            aud: agentA.did,
            can: ['invoice/read'],
            on: RESOURCE,
            iat: BASE,
            ...extra,
          }),
        'exp/ttl',
      );
      assert.equal(code, 'DELEGATION_MALFORMED');
    }
  });
});

describe('ADD-DELEG-00 §5.4 stateful caveats', () => {
  let ledger: InMemoryConsumptionLedger;
  let nonces: InMemoryNonceStore;

  beforeEach(() => {
    ledger = new InMemoryConsumptionLedger();
    nonces = new InMemoryNonceStore();
  });

  async function invoke(
    chain: readonly unknown[],
    proof: string,
    options: { spend?: { currency: string; amountMinor: number }; nonce?: string } = {},
  ) {
    const invocation = await issueInvocation(agentA, {
      aud: service.did,
      cmd: 'invoice/read',
      on: 'https://api.example.com/invoices/42',
      prf: proof,
      iat: BASE + 30,
      ttlSeconds: 60,
      ...(options.nonce === undefined ? {} : { nonce: options.nonce }),
    });
    return verifyInvocation(invocation, chain, {
      selfDid: service.did,
      trustedRoots: [owner.did],
      now: BASE + 40,
      nonceStore: nonces,
      ledger,
      consume: { invocations: 1, ...(options.spend === undefined ? {} : { spend: options.spend }) },
    });
  }

  it('permits spend up to the budget and refuses the next unit', async () => {
    const root = await rootGrant([budget('USD', 500)]);
    const chain = [root];
    const proof = envelopeDigest(root);

    await invoke(chain, proof, { spend: { currency: 'USD', amountMinor: 300 } });
    await invoke(chain, proof, { spend: { currency: 'USD', amountMinor: 200 } });

    const code = await expectCode(
      () => invoke(chain, proof, { spend: { currency: 'USD', amountMinor: 1 } }),
      'budget exhausted',
    );
    assert.equal(code, 'DELEGATION_CAVEAT_FAILED');
  });

  it('refuses a currency the chain does not authorize', async () => {
    const root = await rootGrant([budget('USD', 500)]);
    const code = await expectCode(
      () => invoke([root], envelopeDigest(root), { spend: { currency: 'EUR', amountMinor: 1 } }),
      'wrong currency',
    );
    assert.equal(code, 'DELEGATION_CAVEAT_FAILED');
  });

  it('enforces the invocation count limit', async () => {
    const root = await rootGrant([maxInvocations(2)]);
    const chain = [root];
    const proof = envelopeDigest(root);

    await invoke(chain, proof);
    await invoke(chain, proof);

    const code = await expectCode(() => invoke(chain, proof), 'invocation limit');
    assert.equal(code, 'DELEGATION_CAVEAT_FAILED');
  });

  it('narrows the budget to the minimum across the chain', async () => {
    const root = await rootGrant([budget('USD', 500)]);
    const chain = await attenuateDelegation(agentA, [root], {
      aud: agentB.did,
      can: ['invoice/read'],
      on: 'https://api.example.com/invoices/42',
      iat: BASE + 10,
      ttlSeconds: 600,
      caveats: [budget('USD', 100)],
    });

    const grant = await verifyChain(chain, {
      trustedRoots: [owner.did],
      now: BASE + 20,
      ledger: new InMemoryConsumptionLedger(),
    });
    assert.equal(grant.limits.budgets.get('USD'), 100);
  });

  it('a child stating a larger budget cannot widen it', async () => {
    const root = await rootGrant([budget('USD', 100)]);
    const chain = await attenuateDelegation(agentA, [root], {
      aud: agentB.did,
      can: ['invoice/read'],
      on: 'https://api.example.com/invoices/42',
      iat: BASE + 10,
      ttlSeconds: 600,
      caveats: [budget('USD', 999999)],
    });

    const grant = await verifyChain(chain, {
      trustedRoots: [owner.did],
      now: BASE + 20,
      ledger: new InMemoryConsumptionLedger(),
    });
    assert.equal(grant.limits.budgets.get('USD'), 100);
  });
});

describe('ADD-DELEG-00 §8.2 invocation binding', () => {
  let nonces: InMemoryNonceStore;

  beforeEach(() => {
    nonces = new InMemoryNonceStore();
  });

  async function setup() {
    const root = await rootGrant();
    const chain = [root];
    return { chain, proof: envelopeDigest(root) };
  }

  const baseInvocation = (proof: string) => ({
    aud: service.did,
    cmd: 'invoice/read' as const,
    on: 'https://api.example.com/invoices/42',
    prf: proof,
    iat: BASE + 30,
    ttlSeconds: 60,
  });

  const verifyOptions = () => ({
    selfDid: service.did,
    trustedRoots: [owner.did],
    now: BASE + 40,
    nonceStore: nonces,
  });

  it('accepts a well-formed invocation', async () => {
    const { chain, proof } = await setup();
    const invocation = await issueInvocation(agentA, baseInvocation(proof));
    const result = await verifyInvocation(invocation, chain, verifyOptions());
    assert.equal(result.holder, agentA.did);
  });

  it('rejects a replayed nonce', async () => {
    const { chain, proof } = await setup();
    const invocation = await issueInvocation(agentA, baseInvocation(proof));

    await verifyInvocation(invocation, chain, verifyOptions());
    const code = await expectCode(
      () => verifyInvocation(invocation, chain, verifyOptions()),
      'replay',
    );
    assert.equal(code, 'INVOCATION_REPLAYED');
  });

  it('does not burn a nonce when the invocation is otherwise rejected', async () => {
    const { chain, proof } = await setup();
    const invocation = await issueInvocation(agentA, baseInvocation(proof));

    // Wrong audience: must fail without consuming the nonce.
    await expectCode(
      () => verifyInvocation(invocation, chain, { ...verifyOptions(), selfDid: stranger.did }),
      'audience',
    );

    const result = await verifyInvocation(invocation, chain, verifyOptions());
    assert.equal(result.holder, agentA.did);
  });

  it('rejects an invocation addressed to another service', async () => {
    const { chain, proof } = await setup();
    const invocation = await issueInvocation(agentA, { ...baseInvocation(proof), aud: stranger.did });
    const code = await expectCode(
      () => verifyInvocation(invocation, chain, verifyOptions()),
      'audience',
    );
    assert.equal(code, 'INVOCATION_AUDIENCE_MISMATCH');
  });

  it('rejects an invocation signed by someone other than the holder', async () => {
    const { chain, proof } = await setup();
    // agentB holds nothing in this chain; agentA is the audience.
    const invocation = await issueInvocation(agentB, baseInvocation(proof));
    const code = await expectCode(
      () => verifyInvocation(invocation, chain, verifyOptions()),
      'holder',
    );
    assert.equal(code, 'INVOCATION_HOLDER_MISMATCH');
  });

  it('rejects an invocation whose proof names a different chain', async () => {
    const { chain } = await setup();
    const other = await rootGrant([budget('USD', 1)]);
    const invocation = await issueInvocation(agentA, baseInvocation(envelopeDigest(other)));
    const code = await expectCode(() => verifyInvocation(invocation, chain, verifyOptions()), 'prf');
    assert.equal(code, 'INVOCATION_PROOF_MISMATCH');
  });

  it('rejects substituted arguments', async () => {
    const { chain, proof } = await setup();
    const invocation = await issueInvocation(agentA, {
      ...baseInvocation(proof),
      args: { invoiceId: 42 },
    });

    const code = await expectCode(
      () => verifyInvocation(invocation, chain, { ...verifyOptions(), args: { invoiceId: 99 } }),
      'args',
    );
    assert.equal(code, 'INVOCATION_ARGS_MISMATCH');
  });

  it('rejects an invocation that binds arguments when none are supplied', async () => {
    const { chain, proof } = await setup();
    const invocation = await issueInvocation(agentA, {
      ...baseInvocation(proof),
      args: { invoiceId: 42 },
    });
    const code = await expectCode(
      () => verifyInvocation(invocation, chain, verifyOptions()),
      'missing args',
    );
    assert.equal(code, 'INVOCATION_ARGS_MISMATCH');
  });

  it('rejects an expired invocation', async () => {
    const { chain, proof } = await setup();
    const invocation = await issueInvocation(agentA, baseInvocation(proof));
    const code = await expectCode(
      () => verifyInvocation(invocation, chain, { ...verifyOptions(), now: BASE + 1000 }),
      'expired',
    );
    assert.equal(code, 'INVOCATION_EXPIRED');
  });

  it('rejects an invocation whose lifetime exceeds the accepted maximum', async () => {
    const { chain, proof } = await setup();
    const invocation = await issueInvocation(agentA, {
      ...baseInvocation(proof),
      ttlSeconds: 100000,
    });
    const code = await expectCode(
      () => verifyInvocation(invocation, chain, verifyOptions()),
      'long ttl',
    );
    assert.equal(code, 'INVOCATION_MALFORMED');
  });

  it('rejects a wildcard command', async () => {
    const { proof } = await setup();
    const code = await expectCode(
      () => issueInvocation(agentA, { ...baseInvocation(proof), cmd: 'invoice/*' }),
      'wildcard cmd',
    );
    assert.equal(code, 'INVOCATION_MALFORMED');
  });

  it('rejects a wildcard resource', async () => {
    const { proof } = await setup();
    const code = await expectCode(
      () => issueInvocation(agentA, { ...baseInvocation(proof), on: 'https://api.example.com/*' }),
      'wildcard resource',
    );
    assert.equal(code, 'INVOCATION_MALFORMED');
  });

  it('rejects an ability the chain does not grant', async () => {
    const { chain, proof } = await setup();
    const invocation = await issueInvocation(agentA, { ...baseInvocation(proof), cmd: 'invoice/delete' });
    const code = await expectCode(
      () => verifyInvocation(invocation, chain, verifyOptions()),
      'ability',
    );
    assert.equal(code, 'DELEGATION_ABILITY_DENIED');
  });

  it('rejects a resource the chain does not grant', async () => {
    const { chain, proof } = await setup();
    const invocation = await issueInvocation(agentA, {
      ...baseInvocation(proof),
      on: 'https://api.example.com/payroll/1',
    });
    const code = await expectCode(
      () => verifyInvocation(invocation, chain, verifyOptions()),
      'resource',
    );
    assert.equal(code, 'DELEGATION_RESOURCE_DENIED');
  });
});
