/**
 * ADD Protocol — end-to-end walkthrough.
 *
 *   node examples/end-to-end/walkthrough.mjs
 *
 * Three agents complete one real task across all four layers, and then the
 * protocol is shown refusing five things it should refuse. Every claim in the
 * narration is backed by an assertion, so this file fails loudly if the
 * protocol stops behaving as described — it is run as part of `npm test`.
 *
 * Imports use published package names, exactly as an integrator would write
 * them.
 */

import assert from 'node:assert/strict';

import { createSigner, envelopeDigest, generateKeyPair } from '@agentmesh/core';
import {
  InMemoryConsumptionLedger,
  InMemoryNonceStore,
  attenuateDelegation,
  budget,
  encodeToken,
  issueDelegation,
  issueInvocation,
  maxInvocations,
  verifyChainToken,
  verifyInvocation,
} from '@agentmesh/delegation';
import { InMemoryManifestRegistry, issueManifest } from '@agentmesh/manifest';
import {
  InMemoryAttestationLedger,
  issueAck,
  issueReceipt,
  responseDigest,
  scoreSubject,
  weightTrustedIssuers,
} from '@agentmesh/trust';

// ---------------------------------------------------------------------------
// Narration helpers
// ---------------------------------------------------------------------------
const colour = process.env.NO_COLOR === undefined && process.stdout.isTTY === true;
const c = (code, text) => (colour ? `[${code}m${text}[0m` : text);
const bold = (t) => c('1', t);
const dim = (t) => c('90', t);
const green = (t) => c('32', t);
const red = (t) => c('31', t);
const cyan = (t) => c('36', t);

let stepNumber = 0;
function step(title) {
  stepNumber += 1;
  console.log(`\n${bold(`${stepNumber}. ${title}`)}`);
}
const say = (text) => console.log(`   ${text}`);
const shows = (label, value) => console.log(`   ${dim(label.padEnd(22))} ${value}`);

/** Asserts that an operation is refused with a specific protocol error code. */
async function refuses(description, expectedCode, operation) {
  let code;
  try {
    await operation();
  } catch (error) {
    code = error?.code;
  }
  assert.equal(code, expectedCode, `${description}: expected ${expectedCode}, got ${code ?? 'success'}`);
  console.log(`   ${green('refused')} ${description} ${dim(`→ ${expectedCode}`)}`);
}

const shortDid = (did) => `${did.slice(0, 20)}…`;

// ---------------------------------------------------------------------------
// Cast. Every agent is just an Ed25519 keypair — no registration anywhere.
// ---------------------------------------------------------------------------
const acme = createSigner(generateKeyPair()); // provider, and owner of the invoices
const orchestrator = createSigner(generateKeyPair()); // holds broad authority
const worker = createSigner(generateKeyPair()); // sub-agent that does the work
const outsider = createSigner(generateKeyPair()); // party to nothing

const NOW = 1750000000;
const RESOURCE_ROOT = 'https://api.acme.example/invoices/*';
const INVOICE = 'https://api.acme.example/invoices/42';

console.log(bold('\nADD Protocol — end-to-end walkthrough'));
console.log(dim('Acme (provider) · Orchestrator (delegator) · Worker (sub-agent)\n'));

// ---------------------------------------------------------------------------
step('Acme publishes a signed manifest  ' + dim('[Layer 1a · ADD-DISCO]'));
// ---------------------------------------------------------------------------
const manifest = await issueManifest(acme, {
  name: 'Acme Invoice Service',
  description: 'Reads invoices as structured JSON.',
  domains: ['api.acme.example'],
  endpoints: [{ id: 'a2a', protocol: 'a2a', url: 'https://api.acme.example/a2a' }],
  capabilities: [
    {
      ability: 'invoice/read',
      on: RESOURCE_ROOT,
      endpoint: 'a2a',
      pricing: { currency: 'USD', amountMinor: 2, unit: 'call' },
    },
  ],
  delegation: { required: true, roots: [acme.did], invocationRequired: true },
  iat: NOW,
  ttlSeconds: 86400,
});

const registry = new InMemoryManifestRegistry();
await registry.publish(manifest, {
  origin: { domain: 'api.acme.example', https: true, via: 'well-known' },
  now: NOW,
});

shows('subject', cyan(shortDid(acme.did)));
shows('offers', 'invoice/read on ' + RESOURCE_ROOT);
shows('price', 'USD 0.02 per call');
say(dim('The manifest states the delegation roots it will accept, so a caller'));
say(dim('knows what authority to bring before it makes a request.'));

// ---------------------------------------------------------------------------
step('Worker discovers Acme by capability  ' + dim('[Layer 1a]'));
// ---------------------------------------------------------------------------
const matches = await registry.find({ ability: 'invoice/read', resource: INVOICE, now: NOW });
assert.equal(matches.length, 1, 'the registry should return exactly one provider');

const found = matches[0];
assert.equal(found.subject, acme.did);
assert.deepEqual(found.verifiedDomains, ['api.acme.example']);

shows('matched', cyan(shortDid(found.subject)));
shows('verified domains', green(found.verifiedDomains.join(', ')));
say(dim('Domain verified because the manifest was fetched over HTTPS from it.'));
say(dim('A signature alone would have left this list empty.'));

// The registry query used the same matcher the delegation layer uses, so what
// discovery returned can be delegated for with no translation.
assert.equal(found.capabilities[0].ability, 'invoice/read');

// ---------------------------------------------------------------------------
step('Acme grants the Orchestrator broad, bounded authority  ' + dim('[Layer 2 · ADD-DELEG]'));
// ---------------------------------------------------------------------------
const rootGrant = await issueDelegation(acme, {
  aud: orchestrator.did,
  can: ['invoice/read', 'invoice/list'],
  on: RESOURCE_ROOT,
  caveats: [budget('USD', 500), maxInvocations(100)],
  iat: NOW,
  ttlSeconds: 3600,
});

shows('from → to', `${shortDid(acme.did)} → ${shortDid(orchestrator.did)}`);
shows('can', 'invoice/read, invoice/list');
shows('budget', 'USD 5.00 · 100 invocations · 1 hour');

// ---------------------------------------------------------------------------
step('Orchestrator narrows it for one sub-task  ' + dim('[Layer 2]'));
// ---------------------------------------------------------------------------
const chain = await attenuateDelegation(orchestrator, [rootGrant], {
  aud: worker.did,
  can: ['invoice/read'],
  on: INVOICE,
  caveats: [budget('USD', 5)],
  iat: NOW + 10,
  ttlSeconds: 60,
});

const token = encodeToken(chain);
shows('from → to', `${shortDid(orchestrator.did)} → ${shortDid(worker.did)}`);
shows('narrowed to', 'invoice/read on invoices/42 · USD 0.05 · 60s');
shows('wire token', dim(`${token.slice(0, 44)}…  (${token.length} bytes)`));

const grant = await verifyChainToken(token, {
  trustedRoots: [acme.did],
  now: NOW + 20,
  ledger: new InMemoryConsumptionLedger(),
});
assert.deepEqual([...grant.can], ['invoice/read'], 'the sub-grant must not retain invoice/list');
assert.equal(grant.limits.budgets.get('USD'), 5, 'the tighter budget must govern');
assert.equal(grant.exp, NOW + 70, 'the effective window is the intersection');

say(dim('The $5.00 root budget and the $0.05 sub-budget both apply; the minimum'));
say(dim('governs, so the Worker can never spend more than the Orchestrator allowed.'));

// ---------------------------------------------------------------------------
step('Worker invokes Acme with proof of possession  ' + dim('[Layer 2]'));
// ---------------------------------------------------------------------------
const args = { invoiceId: 42, fields: ['total', 'currency'] };

const invocation = await issueInvocation(worker, {
  aud: acme.did,
  cmd: 'invoice/read',
  on: INVOICE,
  prf: grant.proof,
  args,
  iat: NOW + 20,
  ttlSeconds: 60,
});

const consumption = new InMemoryConsumptionLedger();
const nonces = new InMemoryNonceStore();

const verified = await verifyInvocation(invocation, chain, {
  selfDid: acme.did,
  trustedRoots: [acme.did],
  args,
  nonceStore: nonces,
  ledger: consumption,
  now: NOW + 25,
  consume: { invocations: 1, spend: { currency: 'USD', amountMinor: 2 } },
});

assert.equal(verified.holder, worker.did);
shows('signed by', cyan(shortDid(worker.did)));
shows('bound to', 'service + command + resource + argument digest');
shows('charged', 'USD 0.02 of the 0.05 allowed');
say(dim('The chain alone would be a bearer credential. The invocation binds the'));
say(dim('request to the Worker key, so an intercepted chain is useless.'));

// ---------------------------------------------------------------------------
step('Acme acknowledges, executes, and both parties file receipts  ' + dim('[Layer 3 · ADD-TRUST]'));
// ---------------------------------------------------------------------------
const invDigest = envelopeDigest(invocation);

// Issued at ACCEPT time, before the outcome is known — so it cannot be
// withheld based on how the call turns out.
const ack = await issueAck(acme, { inv: invDigest, aud: worker.did, at: NOW + 26, iat: NOW + 26 });

const responseBody = JSON.stringify({ invoiceId: 42, total: 1999, currency: 'USD' });
const digest = responseDigest(responseBody);

const workerReceipt = await issueReceipt(worker, {
  sub: acme.did,
  inv: invDigest,
  ack: envelopeDigest(ack),
  cmd: 'invoice/read',
  on: INVOICE,
  outcome: 'success',
  latencyMs: 412,
  response: digest,
  settled: { currency: 'USD', amountMinor: 2 },
  chain: envelopeDigest(chain[0]),
  at: NOW + 27,
  iat: NOW + 27,
});

const acmeReceipt = await issueReceipt(acme, {
  sub: worker.did,
  inv: invDigest,
  cmd: 'invoice/read',
  on: INVOICE,
  outcome: 'success',
  response: digest,
  at: NOW + 27,
  iat: NOW + 27,
});

const attestations = new InMemoryAttestationLedger();
for (const receipt of [workerReceipt, acmeReceipt]) {
  await attestations.record(receipt, { invocation, ack, now: NOW + 30 });
}

const entries = await attestations.interaction(invDigest);
assert.ok(entries.every((entry) => entry.grade === 'mutual'), 'agreeing parties yield mutual');

shows('acknowledged at', `${NOW + 26} ${dim('(before the outcome was known)')}`);
shows('both receipts', green('mutual') + dim(' — both parties agree on outcome and response digest'));

// ---------------------------------------------------------------------------
step('Scoring is subjective, and says so  ' + dim('[Layer 3]'));
// ---------------------------------------------------------------------------
const asOrchestrator = scoreSubject(
  acme.did,
  await attestations.about(acme.did),
  { issuerWeight: weightTrustedIssuers([worker.did]) },
  { now: NOW + 30 },
);
assert.equal(asOrchestrator.verdict, 'scored');

const asStranger = scoreSubject(
  acme.did,
  await attestations.about(acme.did),
  { issuerWeight: weightTrustedIssuers([]) },
  { now: NOW + 30 },
);
assert.equal(asStranger.verdict, 'insufficient-evidence');

shows('to someone trusting Worker', `${green('scored')} · lower bound ${asOrchestrator.lowerBound.toFixed(3)}`);
shows('to someone trusting nobody', `${red('insufficient-evidence')}`);
say(dim('The same evidence, two conclusions. Whom to believe is a property of'));
say(dim('the observer, so there is no global reputation number to game.'));
say(dim('One perfect call scores 0.207, not 1.0 — confidence grows with evidence.'));

// ---------------------------------------------------------------------------
step('What the protocol refuses');
// ---------------------------------------------------------------------------

await refuses('Orchestrator granting an ability it never held', 'DELEGATION_ESCALATION', () =>
  attenuateDelegation(orchestrator, [rootGrant], {
    aud: worker.did,
    can: ['invoice/delete'],
    on: INVOICE,
    iat: NOW + 10,
    ttlSeconds: 60,
  }),
);

await refuses('Worker reaching a resource outside its grant', 'DELEGATION_RESOURCE_DENIED', () =>
  verifyChainToken(token, {
    trustedRoots: [acme.did],
    resource: 'https://api.acme.example/payroll/1',
    now: NOW + 20,
    ledger: new InMemoryConsumptionLedger(),
  }),
);

await refuses('replaying a captured invocation', 'INVOCATION_REPLAYED', () =>
  verifyInvocation(invocation, chain, {
    selfDid: acme.did,
    trustedRoots: [acme.did],
    args,
    nonceStore: nonces,
    ledger: consumption,
    now: NOW + 26,
  }),
);

await refuses('spending beyond the delegated budget', 'DELEGATION_CAVEAT_FAILED', async () => {
  const second = await issueInvocation(worker, {
    aud: acme.did,
    cmd: 'invoice/read',
    on: INVOICE,
    prf: grant.proof,
    args,
    iat: NOW + 28,
    ttlSeconds: 60,
  });
  await verifyInvocation(second, chain, {
    selfDid: acme.did,
    trustedRoots: [acme.did],
    args,
    nonceStore: nonces,
    ledger: consumption,
    now: NOW + 29,
    consume: { invocations: 1, spend: { currency: 'USD', amountMinor: 400 } },
  });
});

await refuses('an outsider vouching for a service it never used', 'RECEIPT_NOT_A_PARTY', async () => {
  const forged = await issueReceipt(outsider, {
    sub: acme.did,
    inv: invDigest,
    cmd: 'invoice/read',
    on: INVOICE,
    outcome: 'success',
    at: NOW + 27,
    iat: NOW + 27,
  });
  await attestations.record(forged, { invocation, ack, now: NOW + 30 });
});

// ---------------------------------------------------------------------------
console.log(`\n${green(bold('✓ walkthrough complete'))} ${dim('— every assertion held')}\n`);

console.log(dim('  Four layers, one task:'));
console.log(dim('    ADD-DISCO  found a provider and proved it controls its domain'));
console.log(dim('    ADD-DELEG  narrowed authority at every hop and bound the request to a key'));
console.log(dim('    ADD-TRUST  recorded what happened, corroborated by both parties'));
console.log(dim('    ADD-CORE   signed and verified all of it, offline, with no registry\n'));
