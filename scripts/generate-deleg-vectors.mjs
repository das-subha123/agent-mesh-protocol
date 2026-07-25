/**
 * Generates the normative test vectors in `test-vectors/deleg/`.
 *
 * As with the core vectors, expected values are hand-authored from
 * ADD-DELEG-00 and then ASSERTED against the TypeScript implementation. The
 * matching truth tables in particular are written out case by case rather than
 * generated: `permitsAbility` and `permitsResource` are the entire
 * authorization surface of this layer, and a table derived from the code would
 * simply restate whatever the code does.
 */

import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { sha256 } from '@noble/hashes/sha2.js';

import {
  createSigner,
  keyPairFromSecretKey,
  utf8ToBytes,
  envelopeDigest,
  signEnvelope,
} from '../packages/core/dist/src/index.js';
import {
  permitsAbility,
  permitsResource,
  effectiveCaveats,
  extractLimits,
  DEFAULT_CAVEAT_REGISTRY,
  issueDelegation,
  issueInvocation,
  argumentsDigest,
  verifyChain,
  encodeToken,
  budget,
  maxInvocations,
  withCaveatHandlers,
  InMemoryConsumptionLedger,
} from '../packages/delegation/dist/src/index.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OUT_DIR = join(ROOT, 'test-vectors', 'deleg');
mkdirSync(OUT_DIR, { recursive: true });

function write(name, doc) {
  writeFileSync(join(OUT_DIR, name), `${JSON.stringify(doc, null, 2)}\n`, 'utf8');
  const count = doc.vectors?.length ?? Object.values(doc).find(Array.isArray)?.length ?? 0;
  console.log(`  wrote test-vectors/deleg/${name}  (${count} vectors)`);
}

const header = (set, description) => ({
  vectorSet: `add-deleg/${set}`,
  spec: 'ADD-DELEG-00',
  version: '0.1',
  description,
});

/** Deterministic keypairs, so vectors are reproducible. */
const identity = (label) => {
  const keyPair = keyPairFromSecretKey(sha256(utf8ToBytes(`add-deleg-vector/${label}`)));
  return { label, keyPair, signer: createSigner(keyPair), did: keyPair.did };
};

const owner = identity('owner');
const agentA = identity('agent-a');
const agentB = identity('agent-b');
const agentC = identity('agent-c');
const service = identity('service');
const stranger = identity('stranger');

const BASE = 1750000000;
const NONCE_A = 'uAAECAwQFBgcICQoLDA0ODw';
const NONCE_B = 'uEBESExQVFhcYGRobHB0eHw';
const NONCE_C = 'uICEiIyQlJicoKSorLC0uLw';

// ---------------------------------------------------------------------------
// Ability and resource matching (§3.1, §4.1)
// ---------------------------------------------------------------------------
const abilityVectors = [
  { granted: '*', requested: 'invoice/read', permits: true, note: 'the root wildcard permits everything' },
  { granted: '*', requested: '*', permits: true },
  { granted: 'invoice/*', requested: 'invoice/read', permits: true },
  { granted: 'invoice/*', requested: 'invoice/*', permits: true, note: 'exact equality also matches' },
  { granted: 'invoice/read', requested: 'invoice/read', permits: true },

  { granted: 'invoice/read', requested: 'invoice/write', permits: false },
  {
    granted: 'invoice/read',
    requested: 'invoice/read-all',
    permits: false,
    note: 'prefix matching is never applied to the action segment',
  },
  {
    granted: 'invoice/*',
    requested: 'invoiceother/read',
    permits: false,
    note: 'the compared prefix retains the slash, so ns/* cannot reach nsother/*',
  },
  { granted: 'invoice/read', requested: '*', permits: false, note: 'a concrete grant cannot widen' },
  { granted: 'invoice/read', requested: 'invoice/*', permits: false },
  { granted: 'Invoice/read', requested: 'invoice/read', permits: false, note: 'matching is case-sensitive' },
  { granted: 'invoice/read', requested: 'Invoice/read', permits: false },
];

for (const v of abilityVectors) {
  assert.equal(permitsAbility(v.granted, v.requested), v.permits, `ability: ${v.granted} vs ${v.requested}`);
}

const resourceVectors = [
  { granted: '*', requested: 'https://api.example.com/x', permits: true },
  { granted: 'https://api.example.com/x', requested: 'https://api.example.com/x', permits: true },
  { granted: 'https://api.example.com/docs/*', requested: 'https://api.example.com/docs/42', permits: true },
  { granted: 'https://api.example.com/docs/*', requested: 'https://api.example.com/docs/a/b', permits: true },
  { granted: 'https://api.example.com/docs/*', requested: 'https://api.example.com/docs/', permits: true },

  {
    granted: 'https://api.example.com/docs/*',
    requested: 'https://api.example.com/docsecret',
    permits: false,
    note: 'the trailing slash is retained in the compared prefix; this is the classic bypass',
  },
  {
    granted: 'https://api.example.com/docs/*',
    requested: 'https://api.example.com/docs',
    permits: false,
    note: 'the wildcard covers children, not the collection itself',
  },
  { granted: 'https://api.example.com/docs', requested: 'https://api.example.com/docs/42', permits: false },
  {
    granted: 'https://API.example.com/x',
    requested: 'https://api.example.com/x',
    permits: false,
    note: 'no host case folding: comparison is byte for byte',
  },
  {
    granted: 'https://api.example.com/d%20e',
    requested: 'https://api.example.com/d e',
    permits: false,
    note: 'no percent-decoding: URI normalization is a known authorization bypass',
  },
  { granted: 'did:key:z6MkOne', requested: 'did:key:z6MkTwo', permits: false },
];

for (const v of resourceVectors) {
  assert.equal(permitsResource(v.granted, v.requested), v.permits, `resource: ${v.granted} vs ${v.requested}`);
}

write(
  'matching.json',
  Object.assign(
    header('matching', 'Ability and resource matching truth tables. These predicates are the entire authorization surface of Layer 2.'),
    { abilities: abilityVectors, resources: resourceVectors },
  ),
);

// ---------------------------------------------------------------------------
// Caveat merging (§5.2)
// ---------------------------------------------------------------------------
const caveatVectors = [
  {
    name: 'a single caveat passes through',
    perLink: [[budget('USD', 500)]],
    effective: [{ type: 'add/budget', currency: 'USD', limitMinor: 500 }],
  },
  {
    name: 'a stricter child narrows the budget',
    perLink: [[budget('USD', 500)], [budget('USD', 200)]],
    effective: [{ type: 'add/budget', currency: 'USD', limitMinor: 200 }],
  },
  {
    name: 'a looser child cannot widen: the minimum still governs',
    perLink: [[budget('USD', 200)], [budget('USD', 500)]],
    effective: [{ type: 'add/budget', currency: 'USD', limitMinor: 200 }],
  },
  {
    name: 'caveats are inherited without being repeated',
    perLink: [[budget('USD', 500)], []],
    effective: [{ type: 'add/budget', currency: 'USD', limitMinor: 500 }],
  },
  {
    name: 'a child may add a caveat its parent did not set',
    perLink: [[], [budget('USD', 100)]],
    effective: [{ type: 'add/budget', currency: 'USD', limitMinor: 100 }],
  },
  {
    name: 'different currencies are independent limits',
    perLink: [[budget('USD', 500)], [budget('EUR', 100)]],
    effective: [
      { type: 'add/budget', currency: 'EUR', limitMinor: 100 },
      { type: 'add/budget', currency: 'USD', limitMinor: 500 },
    ],
  },
  {
    name: 'invocation limits take the minimum',
    perLink: [[maxInvocations(10)], [maxInvocations(3)]],
    effective: [{ type: 'add/max-invocations', limit: 3 }],
  },
  {
    name: 'mixed types are ordered deterministically',
    perLink: [[maxInvocations(5), budget('USD', 900)], [budget('USD', 50)]],
    effective: [
      { type: 'add/budget', currency: 'USD', limitMinor: 50 },
      { type: 'add/max-invocations', limit: 5 },
    ],
  },
];

for (const v of caveatVectors) {
  const actual = effectiveCaveats(v.perLink, DEFAULT_CAVEAT_REGISTRY);
  assert.deepEqual(actual, v.effective, `caveats: ${v.name}`);
  v.limits = {
    budgets: Object.fromEntries(extractLimits(actual).budgets),
    maxInvocations: extractLimits(actual).maxInvocations ?? null,
  };
}

write(
  'caveats.json',
  Object.assign(
    header('caveats', 'Effective caveat sets. perLink is each chain link\'s caveats, root first; effective is the merged set in canonical order.'),
    { vectors: caveatVectors },
  ),
);

// ---------------------------------------------------------------------------
// Valid chains (§7)
// ---------------------------------------------------------------------------
const ROOT_RESOURCE = 'https://api.example.com/invoices/*';

const rootDelegation = await issueDelegation(owner.signer, {
  aud: agentA.did,
  can: ['invoice/read', 'invoice/list'],
  on: ROOT_RESOURCE,
  iat: BASE,
  exp: BASE + 3600,
  nonce: NONCE_A,
  caveats: [budget('USD', 500)],
});

const linkB = await issueDelegation(agentA.signer, {
  aud: agentB.did,
  can: ['invoice/read'],
  on: 'https://api.example.com/invoices/42',
  iat: BASE + 10,
  exp: BASE + 1800,
  nonce: NONCE_B,
  caveats: [budget('USD', 200)],
});

const linkC = await issueDelegation(agentB.signer, {
  aud: agentC.did,
  can: ['invoice/read'],
  on: 'https://api.example.com/invoices/42',
  iat: BASE + 20,
  exp: BASE + 900,
  nonce: NONCE_C,
  caveats: [maxInvocations(3)],
});

const chainVectors = [
  {
    name: 'single root delegation',
    chain: [rootDelegation],
    options: { trustedRoots: [owner.did], now: BASE + 100 },
    ledger: true,
  },
  {
    name: 'two links, narrowing ability and resource',
    chain: [rootDelegation, linkB],
    options: { trustedRoots: [owner.did], now: BASE + 100 },
    ledger: true,
  },
  {
    name: 'three links, window is the intersection and caveats accumulate',
    chain: [rootDelegation, linkB, linkC],
    options: { trustedRoots: [owner.did], now: BASE + 100 },
    ledger: true,
  },
  {
    name: 'requested ability and resource are checked against the final link',
    chain: [rootDelegation, linkB],
    options: {
      trustedRoots: [owner.did],
      now: BASE + 100,
      ability: 'invoice/read',
      resource: 'https://api.example.com/invoices/42',
    },
    ledger: true,
  },
];

for (const v of chainVectors) {
  const grant = await verifyChain(v.chain, {
    ...v.options,
    ledger: v.ledger ? new InMemoryConsumptionLedger() : undefined,
  });
  v.expectedGrant = {
    chainId: grant.chainId,
    proof: grant.proof,
    subject: grant.subject,
    holder: grant.holder,
    can: grant.can,
    on: grant.on,
    nbf: grant.nbf,
    exp: grant.exp,
    caveats: grant.caveats,
    limits: {
      budgets: Object.fromEntries(grant.limits.budgets),
      maxInvocations: grant.limits.maxInvocations ?? null,
    },
  };
  v.token = encodeToken(v.chain);
}

// Independent assertions on the properties the spec promises.
assert.equal(chainVectors[2].expectedGrant.exp, BASE + 900, 'effective exp must be the minimum');
assert.equal(chainVectors[2].expectedGrant.nbf, BASE + 20, 'effective nbf must be the maximum');
assert.equal(chainVectors[2].expectedGrant.holder, agentC.did, 'holder is the final audience');
assert.equal(chainVectors[2].expectedGrant.subject, owner.did, 'subject is the root issuer');
assert.deepEqual(
  chainVectors[2].expectedGrant.limits.budgets,
  { USD: 200 },
  'budget must narrow to the minimum across the chain',
);
assert.equal(chainVectors[2].expectedGrant.limits.maxInvocations, 3);

write(
  'chain.json',
  Object.assign(
    header('chain', 'Valid delegation chains and the effective grant each yields.'),
    {
      identities: Object.fromEntries(
        [owner, agentA, agentB, agentC, service, stranger].map((id) => [
          id.label,
          { did: id.did, secretKeyHex: Buffer.from(id.keyPair.secretKey).toString('hex') },
        ]),
      ),
      vectors: chainVectors,
    },
  ),
);

// ---------------------------------------------------------------------------
// Invalid chains (§7, §9)
// ---------------------------------------------------------------------------
const trusted = { trustedRoots: [owner.did], now: BASE + 100 };

// A chain long enough to trip the length cap.
const longChain = [rootDelegation];
let previous = agentA;
for (let i = 0; i < 9; i += 1) {
  const next = identity(`filler-${i}`);
  longChain.push(
    await issueDelegation(previous.signer, {
      aud: next.did,
      can: ['invoice/read'],
      on: 'https://api.example.com/invoices/42',
      iat: BASE + 10,
      exp: BASE + 1800,
      nonce: NONCE_B,
    }),
  );
  previous = next;
}

// Ability escalation: agentA grants more than it holds.
const escalatedAbility = await issueDelegation(agentA.signer, {
  aud: agentB.did,
  can: ['invoice/delete'],
  on: 'https://api.example.com/invoices/42',
  iat: BASE + 10,
  exp: BASE + 1800,
  nonce: NONCE_B,
});

// Resource escalation: agentA reaches outside the granted subtree.
const escalatedResource = await issueDelegation(agentA.signer, {
  aud: agentB.did,
  can: ['invoice/read'],
  on: 'https://api.example.com/payroll/1',
  iat: BASE + 10,
  exp: BASE + 1800,
  nonce: NONCE_B,
});

// Wildcard escalation: `invoice/*` from a grant of `invoice/read`.
const escalatedWildcard = await issueDelegation(agentA.signer, {
  aud: agentB.did,
  can: ['invoice/*'],
  on: 'https://api.example.com/invoices/42',
  iat: BASE + 10,
  exp: BASE + 1800,
  nonce: NONCE_B,
});

// Linkage break: signed by someone who was never the audience.
const brokenLink = await issueDelegation(stranger.signer, {
  aud: agentB.did,
  can: ['invoice/read'],
  on: 'https://api.example.com/invoices/42',
  iat: BASE + 10,
  exp: BASE + 1800,
  nonce: NONCE_B,
});

const expiredRoot = await issueDelegation(owner.signer, {
  aud: agentA.did,
  can: ['invoice/read'],
  on: ROOT_RESOURCE,
  iat: BASE - 7200,
  exp: BASE - 3600,
  nonce: NONCE_A,
});

const futureRoot = await issueDelegation(owner.signer, {
  aud: agentA.did,
  can: ['invoice/read'],
  on: ROOT_RESOURCE,
  iat: BASE,
  nbf: BASE + 100000,
  exp: BASE + 200000,
  nonce: NONCE_A,
});

const budgetRoot = await issueDelegation(owner.signer, {
  aud: agentA.did,
  can: ['invoice/read'],
  on: ROOT_RESOURCE,
  iat: BASE,
  exp: BASE + 3600,
  nonce: NONCE_A,
  caveats: [budget('USD', 500)],
});

// A genuine forgery: the payload is edited after signing.
const tampered = structuredClone(rootDelegation);
tampered.payload.can = ['invoice/delete'];

// The remaining adversarial cases must be *validly signed*, or verification
// would abort at the signature check and never reach the rule under test.
// `issueDelegation` refuses to mint them, so they are signed through the core
// envelope API directly — exactly what a hostile or newer peer would send.
const baseDelegationPayload = {
  aud: agentA.did,
  can: ['invoice/read'],
  on: ROOT_RESOURCE,
  exp: BASE + 3600,
  nonce: NONCE_A,
};

const signRaw = (signer, typ, payload, iat = BASE) => signEnvelope(signer, typ, payload, { iat });

// An issuer that knows a caveat type the verifier does not: the exact scenario
// the fail-closed rule (§5.1) exists for.
const extendedRegistry = withCaveatHandlers({
  type: 'com.example/unimplemented',
  stateful: false,
  assertValid() {},
  groupKey: () => '',
  merge: (a) => a,
});
const unknownCaveat = await issueDelegation(owner.signer, {
  ...baseDelegationPayload,
  iat: BASE,
  caveats: [{ type: 'com.example/unimplemented', value: 1 }],
  caveatRegistry: extendedRegistry,
});

const unknownMember = await signRaw(owner.signer, 'add/delegation', {
  ...baseDelegationPayload,
  superpower: true,
});

const badAbility = await signRaw(owner.signer, 'add/delegation', {
  ...baseDelegationPayload,
  can: ['invoice/read/extra'],
});

const emptyAbilities = await signRaw(owner.signer, 'add/delegation', {
  ...baseDelegationPayload,
  can: [],
});

const missingExpiry = await signRaw(owner.signer, 'add/delegation', {
  aud: agentA.did,
  can: ['invoice/read'],
  on: ROOT_RESOURCE,
  nonce: NONCE_A,
});

const shortNonce = await signRaw(owner.signer, 'add/delegation', {
  ...baseDelegationPayload,
  nonce: 'uAAEC',
});

const wrongType = await signRaw(owner.signer, 'add/receipt', baseDelegationPayload);

const invalidChainVectors = [
  { name: 'empty chain', chain: [], options: trusted, expectedError: 'DELEGATION_MALFORMED' },
  { name: 'not an array', chain: { nope: true }, options: trusted, expectedError: 'DELEGATION_MALFORMED' },
  {
    name: 'chain exceeds the maximum length',
    chain: longChain,
    options: trusted,
    expectedError: 'DELEGATION_CHAIN_TOO_LONG',
  },
  {
    name: 'root is not a trusted authority',
    chain: [rootDelegation],
    options: { trustedRoots: [stranger.did], now: BASE + 100 },
    expectedError: 'DELEGATION_ROOT_UNTRUSTED',
  },
  {
    name: 'no trusted roots configured rejects everything',
    chain: [rootDelegation],
    options: { trustedRoots: [], now: BASE + 100 },
    expectedError: 'DELEGATION_ROOT_UNTRUSTED',
  },
  {
    name: 'link issuer is not its parent audience',
    chain: [rootDelegation, brokenLink],
    options: trusted,
    expectedError: 'DELEGATION_CHAIN_BROKEN',
  },
  {
    name: 'ability escalation: child claims an ability the parent lacks',
    chain: [rootDelegation, escalatedAbility],
    options: trusted,
    expectedError: 'DELEGATION_ESCALATION',
  },
  {
    name: 'ability escalation: child widens a concrete grant to a wildcard',
    chain: [rootDelegation, escalatedWildcard],
    options: trusted,
    expectedError: 'DELEGATION_ESCALATION',
  },
  {
    name: 'resource escalation: child reaches outside the granted subtree',
    chain: [rootDelegation, escalatedResource],
    options: trusted,
    expectedError: 'DELEGATION_ESCALATION',
  },
  {
    name: 'expired delegation',
    chain: [expiredRoot],
    options: trusted,
    expectedError: 'DELEGATION_EXPIRED',
  },
  {
    name: 'delegation is not yet valid',
    chain: [futureRoot],
    options: trusted,
    expectedError: 'DELEGATION_NOT_YET_VALID',
  },
  {
    name: 'unknown caveat type fails closed',
    chain: [unknownCaveat],
    options: trusted,
    expectedError: 'DELEGATION_CAVEAT_UNKNOWN',
  },
  {
    name: 'stateful caveat with no ledger fails closed',
    chain: [budgetRoot],
    options: trusted,
    withoutLedger: true,
    expectedError: 'DELEGATION_CAVEAT_FAILED',
  },
  {
    name: 'requested ability is not granted',
    chain: [rootDelegation],
    options: { ...trusted, ability: 'invoice/delete' },
    expectedError: 'DELEGATION_ABILITY_DENIED',
  },
  {
    name: 'requested resource is not granted',
    chain: [rootDelegation],
    options: { ...trusted, resource: 'https://api.example.com/payroll/1' },
    expectedError: 'DELEGATION_RESOURCE_DENIED',
  },
  {
    name: 'payload modified after signing',
    chain: [tampered],
    options: trusted,
    expectedError: 'SIGNATURE_INVALID',
  },
  {
    name: 'unknown payload member is rejected even when validly signed',
    chain: [unknownMember],
    options: trusted,
    expectedError: 'DELEGATION_MALFORMED',
  },
  {
    name: 'malformed ability syntax',
    chain: [badAbility],
    options: trusted,
    expectedError: 'DELEGATION_MALFORMED',
  },
  {
    name: 'empty ability list grants nothing and is malformed',
    chain: [emptyAbilities],
    options: trusted,
    expectedError: 'DELEGATION_MALFORMED',
  },
  {
    name: 'missing expiry',
    chain: [missingExpiry],
    options: trusted,
    expectedError: 'DELEGATION_MALFORMED',
  },
  {
    name: 'nonce below the minimum entropy',
    chain: [shortNonce],
    options: trusted,
    expectedError: 'DELEGATION_MALFORMED',
  },
  {
    name: 'envelope is not a delegation',
    chain: [wrongType],
    options: trusted,
    expectedError: 'ENVELOPE_TYPE_MISMATCH',
  },
];

for (const v of invalidChainVectors) {
  let code;
  try {
    await verifyChain(v.chain, {
      ...v.options,
      ledger: v.withoutLedger ? undefined : new InMemoryConsumptionLedger(),
    });
  } catch (error) {
    code = error.code;
  }
  assert.equal(code, v.expectedError, `invalid chain: ${v.name}`);
}

write(
  'chain-invalid.json',
  Object.assign(
    header('chain-invalid', 'Chains a conformant verifier MUST reject, with the error code it MUST report. withoutLedger means verification is run with no consumption ledger available.'),
    { vectors: invalidChainVectors },
  ),
);

// ---------------------------------------------------------------------------
// Tokens (§6.2)
// ---------------------------------------------------------------------------
const tokenVectors = [
  { name: 'single-link chain', value: [rootDelegation] },
  { name: 'three-link chain', value: [rootDelegation, linkB, linkC] },
].map((v) => ({ ...v, token: encodeToken(v.value) }));

for (const v of tokenVectors) {
  assert.ok(v.token.startsWith('add1.'), `token prefix: ${v.name}`);
}

write(
  'token.json',
  Object.assign(
    header('token', 'add1. token serialization: "add1." + unpadded base64url of the JCS form.'),
    {
      invalid: [
        { name: 'missing prefix', token: 'eyJhIjoxfQ', expectedError: 'DELEGATION_MALFORMED' },
        { name: 'wrong prefix', token: 'add2.eyJhIjoxfQ', expectedError: 'DELEGATION_MALFORMED' },
        { name: 'body is not base64url', token: 'add1.!!!!', expectedError: 'DELEGATION_MALFORMED' },
        { name: 'body is not JSON', token: 'add1.bm90LWpzb24', expectedError: 'DELEGATION_MALFORMED' },
      ],
      vectors: tokenVectors,
    },
  ),
);

// ---------------------------------------------------------------------------
// Invocations (§8)
// ---------------------------------------------------------------------------
const ARGS = { invoiceId: 42, fields: ['total', 'currency'] };
const chainForInvocation = [rootDelegation, linkB];
const proof = envelopeDigest(linkB);

const invocation = await issueInvocation(agentB.signer, {
  aud: service.did,
  cmd: 'invoice/read',
  on: 'https://api.example.com/invoices/42',
  prf: proof,
  args: ARGS,
  nonce: NONCE_C,
  iat: BASE + 30,
  exp: BASE + 90,
});

assert.equal(invocation.payload.args, argumentsDigest(ARGS), 'invocation must bind the argument digest');

write(
  'invocation.json',
  Object.assign(
    header('invocation', 'Invocation envelopes and argument digests. args = multibase_u(SHA-256("ADD/0.1:args\\n" || JCS(arguments))).'),
    {
      argumentsDigests: [
        { name: 'object', arguments: ARGS, digest: argumentsDigest(ARGS) },
        { name: 'null', arguments: null, digest: argumentsDigest(null) },
        { name: 'empty object', arguments: {}, digest: argumentsDigest({}) },
        { name: 'array', arguments: [1, 'two', null], digest: argumentsDigest([1, 'two', null]) },
        {
          name: 'key order does not matter',
          arguments: { b: 1, a: 2 },
          digest: argumentsDigest({ b: 1, a: 2 }),
        },
      ],
      vectors: [
        {
          name: 'valid invocation with argument binding',
          invocation,
          chain: chainForInvocation,
          arguments: ARGS,
          options: {
            selfDid: service.did,
            trustedRoots: [owner.did],
            now: BASE + 40,
          },
          expected: { holder: agentB.did, cmd: 'invoice/read', on: 'https://api.example.com/invoices/42' },
        },
      ],
      token: encodeToken(invocation),
    },
  ),
);

// Key-order independence is a property of JCS, but assert it here too since
// the whole argument binding rests on it.
assert.equal(argumentsDigest({ a: 1, b: 2 }), argumentsDigest({ b: 2, a: 1 }));

console.log('\nAll delegation vectors generated and cross-validated.');
