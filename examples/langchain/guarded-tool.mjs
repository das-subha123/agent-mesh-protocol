/**
 * Giving a real LangChain tool bounded authority and an audit trail.
 *
 *   node examples/langchain/guarded-tool.mjs
 *
 * Uses the genuine `@langchain/core` DynamicStructuredTool. Every claim is
 * asserted, so this fails loudly if the adapter stops behaving as described.
 */

import assert from 'node:assert/strict';

import { DynamicStructuredTool } from '@langchain/core/tools';
import { z } from 'zod';

import { createSigner, generateKeyPair } from '@agentmesh/core';
import { InMemoryConsumptionLedger, budget, issueDelegation } from '@agentmesh/delegation';
import { InMemoryAttestationLedger, scoreSubject, weightTrustedIssuers } from '@agentmesh/trust';
import { wrapAddTool } from '@agentmesh/langchain';

const colour = process.env.NO_COLOR === undefined && process.stdout.isTTY === true;
const c = (code, text) => (colour ? `[${code}m${text}[0m` : text);
const bold = (t) => c('1', t);
const dim = (t) => c('90', t);
const green = (t) => c('32', t);

const say = (text) => console.log(`   ${text}`);
const step = (title) => console.log(`\n${bold(title)}`);

const acme = createSigner(generateKeyPair()); // the invoice service, and root authority
const agent = createSigner(generateKeyPair()); // our LangChain agent

console.log(bold('\nADD Protocol — guarding a LangChain tool\n'));

// ---------------------------------------------------------------------------
step('An ordinary LangChain tool, with no ADD anything');
// ---------------------------------------------------------------------------
let callsReceived = 0;

const invoiceTool = new DynamicStructuredTool({
  name: 'read_invoice',
  description: 'Reads an invoice by id.',
  schema: z.object({ id: z.number() }),
  func: async ({ id }) => {
    callsReceived += 1;
    return JSON.stringify({ id, total: 1999, currency: 'USD' });
  },
});

say(dim('new DynamicStructuredTool({ name, description, schema, func })'));

// ---------------------------------------------------------------------------
step('Acme grants our agent bounded authority');
// ---------------------------------------------------------------------------
const chain = [
  await issueDelegation(acme, {
    aud: agent.did,
    can: ['invoice/read'],
    on: 'https://api.acme.example/invoices/*',
    caveats: [budget('USD', 100)], // $1.00 total, in minor units
    ttlSeconds: 3600,
  }),
];
say(dim('invoice/read on invoices/* · USD 1.00 total · 1 hour'));

// ---------------------------------------------------------------------------
step('Wrap it — this is the whole integration');
// ---------------------------------------------------------------------------
const attestations = new InMemoryAttestationLedger();
const consumption = new InMemoryConsumptionLedger();

const guarded = wrapAddTool(invoiceTool, {
  signer: agent,
  chain,
  provider: acme.did,
  ability: 'invoice/read',
  resource: (input) => `https://api.acme.example/invoices/${input.id}`,
  budget: { currency: 'USD', amountMinor: 40 }, // $0.40 per call — never a float
  ttlSeconds: 60,
  ledger: attestations,
  enforce: { trustedRoots: [acme.did], consumption },
});

say(dim('wrapAddTool(invoiceTool, { signer, chain, provider, ability, resource, budget })'));

// It is still a LangChain tool: agent executors accept it unchanged.
assert.ok(guarded instanceof DynamicStructuredTool);
assert.equal(guarded.name, 'read_invoice');
say(`${green('✓')} still a DynamicStructuredTool — agent executors accept it unchanged`);

// ---------------------------------------------------------------------------
step('Call it exactly as before');
// ---------------------------------------------------------------------------
const first = JSON.parse(await guarded.invoke({ id: 42 }));
assert.deepEqual(first, { id: 42, total: 1999, currency: 'USD' });
assert.equal(callsReceived, 1, 'the underlying tool still did the work');
say(`output unchanged: ${dim(JSON.stringify(first))}`);

const second = JSON.parse(await guarded.invoke({ id: 43 }));
assert.equal(second.id, 43);

// ---------------------------------------------------------------------------
step('What you got for free');
// ---------------------------------------------------------------------------
const receipts = await attestations.about(acme.did);
assert.equal(receipts.length, 2, 'every call is receipted');
say(`${green('✓')} ${receipts.length} signed receipts, one per call`);

const score = scoreSubject(
  acme.did,
  receipts,
  { issuerWeight: weightTrustedIssuers([agent.did]) },
);
assert.equal(score.verdict, 'scored');
say(`${green('✓')} provider record: ${score.observations} observations, lower bound ${score.lowerBound.toFixed(3)}`);

// The third call would take spend to $1.20 against the $1.00 the agent holds.
let refused;
try {
  await guarded.invoke({ id: 44 });
} catch (error) {
  refused = error.code;
}
assert.equal(refused, 'DELEGATION_CAVEAT_FAILED');
assert.equal(callsReceived, 2, 'the refused call never reached the tool');
say(`${green('✓')} third call refused ${dim('→ DELEGATION_CAVEAT_FAILED')} before the tool ran`);

// ---------------------------------------------------------------------------
console.log(`\n${green(bold('✓ every assertion held'))}\n`);
console.log(dim('  Enforced locally, whatever the service does:'));
console.log(dim('    · authority narrowed to one ability on one concrete resource'));
console.log(dim('    · spend capped in integer minor units, checked before the call'));
console.log(dim('    · a signed receipt for every attempt, successes and failures alike'));
console.log(dim('\n  Not enforced here: whether the service honours any of it.'));
console.log(dim('  That needs the provider to verify — see `agent-mesh dev`.\n'));
