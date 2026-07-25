/**
 * Verification against the real `@langchain/core`.
 *
 * The adapter imports nothing from LangChain, which is what keeps it free of
 * version churn — but that choice is only safe if the prototype-preserving
 * clone genuinely produces something LangChain still recognizes as a tool.
 * A hand-written stand-in cannot establish that; only the real package can.
 *
 * `@langchain/core` is a devDependency here and an optional peer for consumers.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { DynamicStructuredTool, StructuredTool, isLangChainTool } from '@langchain/core/tools';
import { z } from 'zod';

import { createSigner, generateKeyPair } from '@agentmesh/core';
import { InMemoryConsumptionLedger, budget, decodeToken, issueDelegation } from '@agentmesh/delegation';
import { InMemoryAttestationLedger } from '@agentmesh/trust';

import { HEADER_DELEGATION, wrapAddTool, type AddTransport } from '../src/index.js';

const NOW = 1750000000;
const RESOURCE = 'https://api.acme.example/invoices/42';

const acme = createSigner(generateKeyPair());
const agent = createSigner(generateKeyPair());

async function grantChain() {
  return [
    await issueDelegation(acme, {
      aud: agent.did,
      can: ['invoice/read'],
      on: 'https://api.acme.example/invoices/*',
      caveats: [budget('USD', 100)],
      iat: NOW,
      ttlSeconds: 3600,
    }),
  ];
}

function realTool(): DynamicStructuredTool {
  return new DynamicStructuredTool({
    name: 'read_invoice',
    description: 'Reads an invoice by id.',
    schema: z.object({ id: z.number() }),
    func: async (input) => JSON.stringify({ id: input.id, total: 1999 }),
  });
}

const passthrough: AddTransport = async ({ input }) => ({
  output: JSON.stringify({ id: (input as { id: number }).id, total: 1999 }),
  body: 'ok',
});

describe('real @langchain/core interoperability', () => {
  it('the wrapped tool is still a StructuredTool instance', async () => {
    const guarded = wrapAddTool(realTool(), {
      signer: agent,
      chain: await grantChain(),
      provider: acme.did,
      ability: 'invoice/read',
      resource: RESOURCE,
      transport: passthrough,
      now: () => NOW + 10,
    });

    // Agent executors and tool-binding code branch on these. A plain object
    // wrapper would fail every one of them.
    assert.ok(guarded instanceof DynamicStructuredTool);
    assert.ok(guarded instanceof StructuredTool);
    assert.equal(isLangChainTool(guarded), true);
  });

  it('preserves the fields LangChain reads when binding tools to a model', async () => {
    const base = realTool();
    const guarded = wrapAddTool(base, {
      signer: agent,
      chain: await grantChain(),
      provider: acme.did,
      ability: 'invoice/read',
      resource: RESOURCE,
      transport: passthrough,
      now: () => NOW + 10,
    });

    assert.equal(guarded.name, base.name);
    assert.equal(guarded.description, base.description);
    assert.equal(guarded.schema, base.schema);
  });

  it('returns the tool output unchanged through invoke()', async () => {
    const guarded = wrapAddTool(realTool(), {
      signer: agent,
      chain: await grantChain(),
      provider: acme.did,
      ability: 'invoice/read',
      resource: RESOURCE,
      transport: passthrough,
      now: () => NOW + 10,
    });

    const output = await guarded.invoke({ id: 42 });
    assert.deepEqual(JSON.parse(output as string), { id: 42, total: 1999 });
  });

  it('leaves the original tool unguarded, so wrapping is not a mutation', async () => {
    const base = realTool();
    wrapAddTool(base, {
      signer: agent,
      chain: await grantChain(),
      provider: acme.did,
      ability: 'invoice/read',
      resource: RESOURCE,
      transport: passthrough,
      now: () => NOW + 10,
    });

    // The unwrapped tool must still work on its own and mint nothing.
    const output = await base.invoke({ id: 7 });
    assert.deepEqual(JSON.parse(output as string), { id: 7, total: 1999 });
  });

  it('drives the real tool through its own func when no transport is given', async () => {
    const ledger = new InMemoryAttestationLedger();
    const guarded = wrapAddTool(realTool(), {
      signer: agent,
      chain: await grantChain(),
      provider: acme.did,
      ability: 'invoice/read',
      resource: RESOURCE,
      ledger,
      now: () => NOW + 10,
    });

    const output = await guarded.invoke({ id: 5 });
    assert.deepEqual(JSON.parse(output as string), { id: 5, total: 1999 });

    // The audit trail exists even though the tool did its own work.
    const entries = await ledger.about(acme.did);
    assert.equal(entries.length, 1);
    assert.equal(entries[0]?.outcome, 'success');
  });

  it('enforces the agent’s budget across real tool calls', async () => {
    const consumption = new InMemoryConsumptionLedger();
    const guarded = wrapAddTool(realTool(), {
      signer: agent,
      chain: await grantChain(),
      provider: acme.did,
      ability: 'invoice/read',
      resource: RESOURCE,
      budget: { currency: 'USD', amountMinor: 60 },
      transport: passthrough,
      enforce: { trustedRoots: [acme.did], consumption },
      now: () => NOW + 10,
    });

    await guarded.invoke({ id: 1 });
    // 60 + 60 exceeds the 100 minor units this agent holds.
    await assert.rejects(() => guarded.invoke({ id: 2 }), /DELEGATION_CAVEAT_FAILED/);
  });

  it('narrows the credential it sends on a real tool call', async () => {
    let seen: Record<string, string> = {};
    const capturing: AddTransport = async ({ headers, input }) => {
      seen = { ...headers };
      return { output: JSON.stringify(input), body: 'ok' };
    };

    const guarded = wrapAddTool(realTool(), {
      signer: agent,
      chain: await grantChain(),
      provider: acme.did,
      ability: 'invoice/read',
      resource: (input) => `https://api.acme.example/invoices/${(input as { id: number }).id}`,
      transport: capturing,
      now: () => NOW + 10,
    });

    await guarded.invoke({ id: 99 });

    const chain = decodeToken(seen[HEADER_DELEGATION]!) as Record<string, any>[];
    const leaf = chain[chain.length - 1]!;
    assert.equal(leaf['payload'].on, 'https://api.acme.example/invoices/99');
    assert.deepEqual(leaf['payload'].can, ['invoice/read']);
  });
});
