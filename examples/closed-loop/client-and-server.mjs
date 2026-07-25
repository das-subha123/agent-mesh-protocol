/**
 * The closed loop: a guarded client calling an enforcing server.
 *
 *   node examples/closed-loop/client-and-server.mjs
 *
 * Everything before this example was one half. The client adapter narrowed
 * authority and kept records; the server verified nothing. Here a real Express
 * service runs the provider middleware, and the two halves meet: the request is
 * rejected or admitted on cryptographic grounds, and both parties end up with
 * receipts that corroborate each other.
 *
 * Every claim is asserted, so this fails loudly if either half regresses.
 */

import assert from 'node:assert/strict';

import express from 'express';

import { createSigner, envelopeDigest, generateKeyPair } from '@agentmesh/core';
import {
  InMemoryConsumptionLedger,
  InMemoryNonceStore,
  budget,
  encodeToken,
  issueDelegation,
  issueInvocation,
} from '@agentmesh/delegation';
import { InMemoryAttestationLedger, scoreSubject, weightTrustedIssuers } from '@agentmesh/trust';
import { guardedCall, httpTransport } from '@agentmesh/langchain';
import { addContext, createAddMiddleware } from '@agentmesh/server';

const colour = process.env.NO_COLOR === undefined && process.stdout.isTTY === true;
const c = (code, text) => (colour ? `[${code}m${text}[0m` : text);
const bold = (t) => c('1', t);
const dim = (t) => c('90', t);
const green = (t) => c('32', t);

const say = (text) => console.log(`   ${text}`);
const step = (title) => console.log(`\n${bold(title)}`);

const acme = createSigner(generateKeyPair()); // the service, and root authority
const agent = createSigner(generateKeyPair()); // our client agent

console.log(bold('\nADD Protocol — the closed loop\n'));

// ---------------------------------------------------------------------------
step('Acme runs an ordinary Express service, plus one middleware');
// ---------------------------------------------------------------------------
const nonces = new InMemoryNonceStore();
const providerLedger = new InMemoryConsumptionLedger();

let handlerCalls = 0;
let seenClient;

const app = express();
app.use(express.json());

app.use(
  '/v1',
  createAddMiddleware({
    signer: acme,
    trustedRoots: [acme.did], // no default: trusting everyone would be no security
    nonceStore: nonces,
    ledger: providerLedger,
    autoReceipt: true,
    consume: { invocations: 1, spend: { currency: 'USD', amountMinor: 2 } },
  }),
);

app.post('/v1/invoice', (request, response) => {
  handlerCalls += 1;
  seenClient = addContext(request).clientDid;
  response.json({ id: request.body.id, total: 1999, currency: 'USD' });
});

const server = await new Promise((resolve) => {
  const s = app.listen(0, '127.0.0.1', () => resolve(s));
});
const base = `http://127.0.0.1:${server.address().port}`;

say(dim('app.use("/v1", createAddMiddleware({ signer, trustedRoots, nonceStore }))'));
say(`listening on ${dim(base)}`);

// ---------------------------------------------------------------------------
step('An unauthenticated call is refused before the handler runs');
// ---------------------------------------------------------------------------
const bare = await fetch(`${base}/v1/invoice`, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ id: 42 }),
});
const problem = await bare.json();

assert.equal(bare.status, 401);
assert.equal(problem.code, 'ADD_CREDENTIALS_MISSING');
assert.equal(handlerCalls, 0);
say(`${green('✓')} ${bare.status} ${dim(problem.code)} — handler never invoked`);

// ---------------------------------------------------------------------------
step('Acme grants our agent bounded authority');
// ---------------------------------------------------------------------------
const chain = [
  await issueDelegation(acme, {
    aud: agent.did,
    can: ['invoice/read'],
    on: 'https://api.acme.example/invoices/*',
    caveats: [budget('USD', 100)],
    ttlSeconds: 3600,
  }),
];
say(dim('invoice/read on invoices/* · USD 1.00 · 1 hour'));

// ---------------------------------------------------------------------------
step('The guarded client calls the enforcing server');
// ---------------------------------------------------------------------------
const clientLedger = new InMemoryAttestationLedger();

const result = await guardedCall(
  { id: 42 },
  {
    signer: agent,
    chain,
    provider: acme.did,
    ability: 'invoice/read',
    resource: 'https://api.acme.example/invoices/42',
    budget: { currency: 'USD', amountMinor: 5 },
    transport: httpTransport({ url: `${base}/v1/invoice` }),
    ledger: clientLedger,
  },
);

assert.deepEqual(result.output, { id: 42, total: 1999, currency: 'USD' });
assert.equal(handlerCalls, 1);
assert.equal(seenClient, agent.did, 'the service knows exactly who called');

say(`${green('✓')} output: ${dim(JSON.stringify(result.output))}`);
say(`${green('✓')} service identified caller as ${dim(seenClient.slice(0, 24) + '…')}`);

// The provider acknowledged at accept time — before it knew the outcome.
assert.notEqual(result.ack, undefined);
say(`${green('✓')} acknowledgment received ${dim('(signed before the work was done)')}`);

// ---------------------------------------------------------------------------
step('Both parties hold receipts, and they agree');
// ---------------------------------------------------------------------------
assert.notEqual(result.providerReceipt, undefined, 'the server returned its own receipt');

// Both accounts of one interaction, graded together. The invocation is what
// makes them checkable: without it neither receipt establishes that the
// interaction occurred at all (ADD-TRUST-00 §6).
const interactions = new InMemoryAttestationLedger();
for (const receipt of [result.receipt, result.providerReceipt]) {
  await interactions.record(receipt, { invocation: result.invocation, ack: result.ack });
}

const entries = await interactions.interaction(result.invocationDigest);
assert.equal(entries.length, 2, 'one receipt from each party');
assert.ok(entries.every((entry) => entry.grade === 'mutual'), 'the two accounts agree');

say(`${green('✓')} two receipts, graded ${bold('mutual')} ${dim('— both parties agree on what happened')}`);
say(dim('   neither side had to be trusted for that: each signed its own account'));

// ---------------------------------------------------------------------------
step('Defence in depth: the client refuses, and so would the server');
// ---------------------------------------------------------------------------
let clientRefusal;
try {
  await guardedCall(
    { id: 42 },
    {
      signer: agent,
      chain,
      provider: acme.did,
      ability: 'invoice/read',
      resource: 'https://api.acme.example/payroll/1', // outside the granted subtree
      transport: httpTransport({ url: `${base}/v1/invoice` }),
    },
  );
} catch (error) {
  clientRefusal = error.code;
}

// The adapter cannot even build the credential: attenuating to a resource the
// agent was never granted is refused at mint time, so nothing leaves the host.
assert.equal(clientRefusal, 'DELEGATION_ESCALATION');
assert.equal(handlerCalls, 1, 'no request was made at all');
say(`${green('✓')} client refused ${dim('→ DELEGATION_ESCALATION, before any bytes left the process')}`);

// But the server must not depend on that. A hostile caller skips the adapter
// entirely and presents a chain rooted in a key Acme never trusted.
const rogueRoot = createSigner(generateKeyPair());
const rogueChain = [
  await issueDelegation(rogueRoot, {
    aud: agent.did,
    can: ['invoice/read'],
    on: 'https://api.acme.example/invoices/*',
    ttlSeconds: 3600,
  }),
];
const forged = await issueInvocation(agent, {
  aud: acme.did,
  cmd: 'invoice/read',
  on: 'https://api.acme.example/invoices/42',
  prf: envelopeDigest(rogueChain[0]),
  args: { id: 42 },
  ttlSeconds: 60,
});

const rejected = await fetch(`${base}/v1/invoice`, {
  method: 'POST',
  headers: {
    'content-type': 'application/json',
    'x-agent-delegation': encodeToken(rogueChain),
    'x-agent-invocation': encodeToken(forged),
  },
  body: JSON.stringify({ id: 42 }),
});
const rejection = await rejected.json();

assert.equal(rejected.status, 403);
assert.equal(rejection.code, 'DELEGATION_ROOT_UNTRUSTED');
assert.equal(handlerCalls, 1, 'the handler still ran exactly once');
say(`${green('✓')} server refused ${dim(`→ ${rejected.status} ${rejection.code}`)}`);
say(dim('   a perfectly valid signature, rooted in a key this service does not trust'));

// ---------------------------------------------------------------------------
step('What the service can now say about this client');
// ---------------------------------------------------------------------------
const score = scoreSubject(
  agent.did,
  [],
  { issuerWeight: weightTrustedIssuers([acme.did]) },
);
assert.equal(score.verdict, 'insufficient-evidence');
say(dim('nothing yet — one interaction is not a reputation, by design'));

await new Promise((resolve) => server.close(resolve));

console.log(`\n${green(bold('✓ every assertion held'))}\n`);
console.log(dim('  The loop is closed:'));
console.log(dim('    client  narrows authority, binds the request, records the outcome'));
console.log(dim('    server  verifies all of it, acknowledges on accept, receipts on completion'));
console.log(dim('    neither trusts the other, and both end up with evidence\n'));
