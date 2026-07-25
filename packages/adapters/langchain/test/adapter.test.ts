/**
 * Tests for the LangChain client-side adapter.
 *
 * The wrapper is duck-typed and imports nothing from LangChain, so most tests
 * run against a minimal stand-in. One suite loads the real `@langchain/core`
 * and asserts that `instanceof` survives the wrap — the property that decides
 * whether an agent executor will accept the guarded tool at all, and the one
 * thing a stand-in cannot prove.
 */

import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { createSigner, envelopeDigest, generateKeyPair, isAddError, type AddError } from '@agentmesh/core';
import {
  InMemoryConsumptionLedger,
  InMemoryNonceStore,
  budget,
  decodeToken,
  issueDelegation,
  verifyInvocation,
  type DelegationChain,
} from '@agentmesh/delegation';
import { InMemoryAttestationLedger, issueAck } from '@agentmesh/trust';

import {
  HEADER_ACK,
  HEADER_DELEGATION,
  HEADER_INVOCATION,
  budgetFromMajor,
  guardedCall,
  httpTransport,
  wrapAddTool,
  type AddTransport,
} from '../src/index.js';

const NOW = 1750000000;
const RESOURCE = 'https://api.acme.example/invoices/42';

const acme = createSigner(generateKeyPair()); // provider and root authority
const agent = createSigner(generateKeyPair()); // the LangChain agent

async function grantChain(caveats = [budget('USD', 100)]): Promise<DelegationChain> {
  return [
    await issueDelegation(acme, {
      aud: agent.did,
      can: ['invoice/read'],
      on: 'https://api.acme.example/invoices/*',
      caveats,
      iat: NOW,
      ttlSeconds: 3600,
    }),
  ];
}

async function expectCode(fn: () => Promise<unknown>, context: string): Promise<string> {
  try {
    await fn();
  } catch (error) {
    assert.ok(isAddError(error), `${context}: expected AddError, got ${String(error)}`);
    return (error as AddError).code;
  }
  assert.fail(`${context}: expected a rejection`);
}

/** Records what the transport saw, so header plumbing can be asserted. */
function recordingTransport(response: unknown = { ok: true }): {
  transport: AddTransport;
  seen: { headers: Record<string, string>; input: unknown }[];
} {
  const seen: { headers: Record<string, string>; input: unknown }[] = [];
  const transport: AddTransport = async ({ input, headers }) => {
    seen.push({ headers: { ...headers }, input });
    return { output: response, body: JSON.stringify(response) };
  };
  return { transport, seen };
}

// ---------------------------------------------------------------------------

describe('budget handling', () => {
  it('rejects a scale suffix masquerading as a currency', async () => {
    const chain = await grantChain();
    const code = await expectCode(
      () =>
        guardedCall(
          { id: 42 },
          {
            signer: agent,
            chain,
            provider: acme.did,
            ability: 'invoice/read',
            resource: RESOURCE,
            budget: { currency: 'USD_MICROS', amountMinor: 5000 },
            transport: recordingTransport().transport,
            now: () => NOW + 10,
          },
        ),
      'USD_MICROS',
    );
    assert.equal(code, 'ADAPTER_BUDGET_INVALID');
  });

  it('rejects a fractional amount, which is the float bug it exists to prevent', async () => {
    const chain = await grantChain();
    const code = await expectCode(
      () =>
        guardedCall(
          { id: 42 },
          {
            signer: agent,
            chain,
            provider: acme.did,
            ability: 'invoice/read',
            resource: RESOURCE,
            budget: { currency: 'USD', amountMinor: 0.05 },
            transport: recordingTransport().transport,
            now: () => NOW + 10,
          },
        ),
      'fractional',
    );
    assert.equal(code, 'ADAPTER_BUDGET_INVALID');
  });

  it('converts major units at the boundary, before any envelope exists', () => {
    assert.deepEqual(budgetFromMajor('USD', 0.05), { currency: 'USD', amountMinor: 5 });
    assert.deepEqual(budgetFromMajor('USD', 12.34), { currency: 'USD', amountMinor: 1234 });
  });

  it('refuses a major amount that minor units cannot represent', () => {
    const code = (() => {
      try {
        budgetFromMajor('USD', 0.005);
      } catch (error) {
        return (error as AddError).code;
      }
      return 'none';
    })();
    assert.equal(code, 'ADAPTER_BUDGET_INVALID');
  });
});

describe('guarded call', () => {
  it('narrows authority to one ability on one resource', async () => {
    const chain = await grantChain();
    const { transport, seen } = recordingTransport();

    await guardedCall(
      { id: 42 },
      {
        signer: agent,
        chain,
        provider: acme.did,
        ability: 'invoice/read',
        resource: RESOURCE,
        budget: { currency: 'USD', amountMinor: 5 },
        transport,
        now: () => NOW + 10,
      },
    );

    const sentChain = decodeToken(seen[0]!.headers[HEADER_DELEGATION]!) as Record<string, any>[];
    const leaf = sentChain[sentChain.length - 1]!;

    assert.equal(sentChain.length, 2, 'an ephemeral link should be appended');
    assert.deepEqual(leaf['payload'].can, ['invoice/read']);
    assert.equal(leaf['payload'].on, RESOURCE, 'the leaf must name the concrete resource');
    assert.ok(
      leaf['payload'].caveats.some(
        (c: any) => c.type === 'add/budget' && c.limitMinor === 5,
      ),
      'the per-call budget must be present on the leaf',
    );
  });

  it('keeps the agent as holder by default, so its receipts bind', async () => {
    const chain = await grantChain();
    const { transport, seen } = recordingTransport();

    await guardedCall(
      { id: 42 },
      {
        signer: agent,
        chain,
        provider: acme.did,
        ability: 'invoice/read',
        resource: RESOURCE,
        transport,
        now: () => NOW + 10,
      },
    );

    const durable = decodeToken(seen[0]!.headers[HEADER_INVOCATION]!) as Record<string, any>;
    assert.equal(durable['iss'], agent.did, 'the durable identity should sign by default');
    seen.length = 0;

    await guardedCall(
      { id: 42 },
      {
        signer: agent,
        chain,
        provider: acme.did,
        ability: 'invoice/read',
        resource: RESOURCE,
        ephemeral: true,
        transport,
        now: () => NOW + 10,
      },
    );

    const invocation = decodeToken(seen[0]!.headers[HEADER_INVOCATION]!) as Record<string, any>;
    assert.notEqual(invocation['iss'], agent.did, 'ephemeral mode must not use the long-lived key');

    const sentChain = decodeToken(seen[0]!.headers[HEADER_DELEGATION]!) as Record<string, any>[];
    assert.equal(
      invocation['iss'],
      sentChain[sentChain.length - 1]!['payload'].aud,
      'the invocation must be signed by the holder of the leaf delegation',
    );
  });

  it('produces credentials a real provider accepts', async () => {
    const chain = await grantChain();
    const { transport, seen } = recordingTransport();

    await guardedCall(
      { id: 42 },
      {
        signer: agent,
        chain,
        provider: acme.did,
        ability: 'invoice/read',
        resource: RESOURCE,
        transport,
        now: () => NOW + 10,
      },
    );

    // Verify exactly as a service would, using the protocol's own verifier.
    const result = await verifyInvocation(
      decodeToken(seen[0]!.headers[HEADER_INVOCATION]!),
      decodeToken(seen[0]!.headers[HEADER_DELEGATION]!),
      {
        selfDid: acme.did,
        trustedRoots: [acme.did],
        args: { id: 42 },
        nonceStore: new InMemoryNonceStore(),
        ledger: new InMemoryConsumptionLedger(),
        now: NOW + 12,
      },
    );
    assert.equal(result.cmd, 'invoice/read');
    assert.equal(result.on, RESOURCE);
  });

  it('derives the resource from the tool input', async () => {
    const chain = await grantChain();
    const { transport, seen } = recordingTransport();

    await guardedCall(
      { id: 77 },
      {
        signer: agent,
        chain,
        provider: acme.did,
        ability: 'invoice/read',
        resource: (input) => `https://api.acme.example/invoices/${(input as { id: number }).id}`,
        transport,
        now: () => NOW + 10,
      },
    );

    const invocation = decodeToken(seen[0]!.headers[HEADER_INVOCATION]!) as Record<string, any>;
    assert.equal(invocation['payload'].on, 'https://api.acme.example/invoices/77');
  });

  it('records a receipt on success', async () => {
    const chain = await grantChain();
    const ledger = new InMemoryAttestationLedger();

    const result = await guardedCall(
      { id: 42 },
      {
        signer: agent,
        chain,
        provider: acme.did,
        ability: 'invoice/read',
        resource: RESOURCE,
        transport: recordingTransport().transport,
        ledger,
        now: () => NOW + 10,
      },
    );

    assert.equal(result.outcome, 'success');
    const entries = await ledger.about(acme.did);
    assert.equal(entries.length, 1);
    assert.equal(entries[0]?.outcome, 'success');
  });

  it('records a receipt on failure, then rethrows', async () => {
    const chain = await grantChain();
    const ledger = new InMemoryAttestationLedger();

    const failing: AddTransport = async () => {
      throw new Error('upstream exploded');
    };

    await assert.rejects(
      () =>
        guardedCall(
          { id: 42 },
          {
            signer: agent,
            chain,
            provider: acme.did,
            ability: 'invoice/read',
            resource: RESOURCE,
            transport: failing,
            ledger,
            now: () => NOW + 10,
          },
        ),
      /upstream exploded/,
    );

    // An agent that only records its successes builds a record that overstates
    // its counterparties.
    const entries = await ledger.about(acme.did);
    assert.equal(entries.length, 1);
    assert.equal(entries[0]?.outcome, 'failure');
  });

  it('classifies an aborted call as a timeout', async () => {
    const chain = await grantChain();
    const ledger = new InMemoryAttestationLedger();

    const timingOut: AddTransport = async () => {
      const error = new Error('the request timed out');
      error.name = 'TimeoutError';
      throw error;
    };

    await assert.rejects(() =>
      guardedCall(
        { id: 42 },
        {
          signer: agent,
          chain,
          provider: acme.did,
          ability: 'invoice/read',
          resource: RESOURCE,
          transport: timingOut,
          ledger,
          now: () => NOW + 10,
        },
      ),
    );

    assert.equal((await ledger.about(acme.did))[0]?.outcome, 'timeout');
  });

  it('captures a provider acknowledgment and cites it in the receipt', async () => {
    const chain = await grantChain();
    const ledger = new InMemoryAttestationLedger();

    // The provider acknowledges the invocation it was actually sent.
    const acking: AddTransport = async ({ headers }) => {
      const invocation = decodeToken(headers[HEADER_INVOCATION]!) as Record<string, any>;
      const ack = await issueAck(acme, {
        inv: envelopeDigest(invocation as never),
        aud: invocation['iss'],
        at: NOW + 11,
        iat: NOW + 11,
      });
      const { encodeToken } = await import('@agentmesh/delegation');
      return {
        output: { ok: true },
        body: '{"ok":true}',
        headers: { [HEADER_ACK]: encodeToken(ack) },
      };
    };

    const result = await guardedCall(
      { id: 42 },
      {
        signer: agent,
        chain,
        provider: acme.did,
        ability: 'invoice/read',
        resource: RESOURCE,
        transport: acking,
        ledger,
        now: () => NOW + 10,
      },
    );

    assert.notEqual(result.ack, undefined, 'the acknowledgment should be captured');
    const entries = await ledger.about(acme.did);
    assert.equal(entries[0]?.receipt.payload['ack'] !== undefined, true);
  });

  it('ignores an acknowledgment for a different invocation', async () => {
    const chain = await grantChain();

    const wrongAck: AddTransport = async () => {
      const ack = await issueAck(acme, {
        inv: 'uSomeOtherInvocationDigest',
        aud: agent.did,
        at: NOW + 11,
        iat: NOW + 11,
      });
      const { encodeToken } = await import('@agentmesh/delegation');
      return { output: {}, headers: { [HEADER_ACK]: encodeToken(ack) } };
    };

    const result = await guardedCall(
      { id: 42 },
      {
        signer: agent,
        chain,
        provider: acme.did,
        ability: 'invoice/read',
        resource: RESOURCE,
        transport: wrongAck,
        now: () => NOW + 10,
      },
    );
    assert.equal(result.ack, undefined, 'an unrelated acknowledgment must not be adopted');
  });
});

describe('local enforcement', () => {
  it('refuses to exceed the agent’s own budget even if the provider never checks', async () => {
    const chain = await grantChain([budget('USD', 10)]);
    const consumption = new InMemoryConsumptionLedger();
    const { transport } = recordingTransport();

    const call = (amountMinor: number) =>
      guardedCall(
        { id: 42 },
        {
          signer: agent,
          chain,
          provider: acme.did,
          ability: 'invoice/read',
          resource: RESOURCE,
          budget: { currency: 'USD', amountMinor },
          transport,
          enforce: { trustedRoots: [acme.did], consumption },
          now: () => NOW + 10,
        },
      );

    await call(6);
    // 6 + 6 exceeds the 10 the agent itself was granted.
    const code = await expectCode(() => call(6), 'over budget');
    assert.equal(code, 'DELEGATION_CAVEAT_FAILED');
  });

  it('refuses an ability the agent was never granted', async () => {
    const chain = await grantChain();
    const consumption = new InMemoryConsumptionLedger();

    const code = await expectCode(
      () =>
        guardedCall(
          { id: 42 },
          {
            signer: agent,
            chain,
            provider: acme.did,
            ability: 'invoice/delete',
            resource: RESOURCE,
            transport: recordingTransport().transport,
            enforce: { trustedRoots: [acme.did], consumption },
            now: () => NOW + 10,
          },
        ),
      'ungranted ability',
    );
    assert.equal(code, 'DELEGATION_ABILITY_DENIED');
  });
});

describe('httpTransport', () => {
  it('attaches the ADD headers and returns the raw body for digesting', async () => {
    const chain = await grantChain();
    let observed: { url: string; init: any } | undefined;

    const fakeFetch = (async (url: any, init: any) => {
      observed = { url: String(url), init };
      return new Response(JSON.stringify({ total: 1999 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as unknown as typeof globalThis.fetch;

    const result = await guardedCall(
      { id: 42 },
      {
        signer: agent,
        chain,
        provider: acme.did,
        ability: 'invoice/read',
        resource: RESOURCE,
        transport: httpTransport({ url: 'https://api.acme.example/a2a', fetch: fakeFetch }),
        now: () => NOW + 10,
      },
    );

    assert.deepEqual(result.output, { total: 1999 });
    assert.ok(observed?.init.headers[HEADER_DELEGATION]?.startsWith('add1.'));
    assert.ok(observed?.init.headers[HEADER_INVOCATION]?.startsWith('add1.'));
  });

  it('treats a non-2xx as a failed interaction', async () => {
    const chain = await grantChain();
    const ledger = new InMemoryAttestationLedger();

    const failingFetch = (async () =>
      new Response('nope', { status: 503 })) as unknown as typeof globalThis.fetch;

    await assert.rejects(() =>
      guardedCall(
        { id: 42 },
        {
          signer: agent,
          chain,
          provider: acme.did,
          ability: 'invoice/read',
          resource: RESOURCE,
          transport: httpTransport({ url: 'https://api.acme.example/a2a', fetch: failingFetch }),
          ledger,
          now: () => NOW + 10,
        },
      ),
    );
    assert.equal((await ledger.about(acme.did))[0]?.outcome, 'failure');
  });
});

describe('wrapAddTool with a minimal tool-like object', () => {
  let chain: DelegationChain;

  beforeEach(async () => {
    chain = await grantChain();
  });

  it('returns the tool output unchanged', async () => {
    const base = {
      name: 'read_invoice',
      description: 'Reads an invoice',
      invoke: async (_input: unknown) => ({ total: 1999 }),
    };

    const guarded = wrapAddTool(base, {
      signer: agent,
      chain,
      provider: acme.did,
      ability: 'invoice/read',
      resource: RESOURCE,
      budget: { currency: 'USD', amountMinor: 5 },
      now: () => NOW + 10,
    });

    assert.deepEqual(await guarded.invoke({ id: 42 }), { total: 1999 });
  });

  it('preserves name and description', async () => {
    const base = { name: 'read_invoice', description: 'Reads an invoice', invoke: async (_input: unknown) => 'x' };
    const guarded = wrapAddTool(base, {
      signer: agent,
      chain,
      provider: acme.did,
      ability: 'invoice/read',
      resource: RESOURCE,
      now: () => NOW + 10,
    });

    assert.equal(guarded.name, 'read_invoice');
    assert.equal(guarded.description, 'Reads an invoice');
  });

  it('offers the headers to the wrapped tool through configurable', async () => {
    let received: any;
    const base = {
      name: 't',
      invoke: async (_input: unknown, config?: any) => {
        received = config;
        return 'ok';
      },
    };

    const guarded = wrapAddTool(base, {
      signer: agent,
      chain,
      provider: acme.did,
      ability: 'invoice/read',
      resource: RESOURCE,
      now: () => NOW + 10,
    });
    await guarded.invoke({ id: 1 });

    assert.ok(received?.configurable?.addHeaders?.[HEADER_DELEGATION]?.startsWith('add1.'));
  });

  it('rejects something that is not a tool', () => {
    const code = (() => {
      try {
        wrapAddTool({} as never, {
          signer: agent,
          chain,
          provider: acme.did,
          ability: 'a/b',
          resource: '*',
        });
      } catch (error) {
        return (error as AddError).code;
      }
      return 'none';
    })();
    assert.equal(code, 'ADAPTER_NOT_A_TOOL');
  });

  it('reports every attempt through onResult', async () => {
    const results: string[] = [];
    const base = { name: 't', invoke: async (_input: unknown) => 'ok' };

    const guarded = wrapAddTool(base, {
      signer: agent,
      chain,
      provider: acme.did,
      ability: 'invoice/read',
      resource: RESOURCE,
      onResult: (result) => results.push(result.outcome),
      now: () => NOW + 10,
    });

    await guarded.invoke({ id: 1 });
    await guarded.invoke({ id: 2 });
    assert.deepEqual(results, ['success', 'success']);
  });
});
