/**
 * Tests for the provider-side middleware.
 *
 * Driven over real HTTP against a real Express app, because the things most
 * likely to break — header casing, body parsing order, whether the
 * acknowledgment survives a thrown handler — only exist once a real server is
 * in the loop.
 */

import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';

import express from 'express';

import { createSigner, generateKeyPair, envelopeDigest } from '@agentmesh/core';
import {
  InMemoryConsumptionLedger,
  InMemoryNonceStore,
  budget,
  decodeToken,
  encodeToken,
  issueDelegation,
  issueInvocation,
  type DelegationChain,
} from '@agentmesh/delegation';
import { InMemoryAttestationLedger, verifyAck, verifyReceipt } from '@agentmesh/trust';

import {
  HEADER_ACK,
  HEADER_RECEIPT,
  addContext,
  createAddMiddleware,
  statusForCode,
  withAddVerification,
} from '../src/index.js';

const NOW = 1750000000;
const RESOURCE = 'https://api.acme.example/invoices/42';

const acme = createSigner(generateKeyPair()); // the service, and root authority
const client = createSigner(generateKeyPair());
const stranger = createSigner(generateKeyPair());

async function chainFor(holder = client, caveats = [budget('USD', 100)]): Promise<DelegationChain> {
  return [
    await issueDelegation(acme, {
      aud: holder.did,
      can: ['invoice/read'],
      on: 'https://api.acme.example/invoices/*',
      caveats,
      iat: NOW,
      ttlSeconds: 3600,
    }),
  ];
}

async function credentials(
  chain: DelegationChain,
  args: unknown,
  signer = client,
  overrides: { aud?: string; cmd?: string; on?: string } = {},
) {
  const invocation = await issueInvocation(signer, {
    aud: overrides.aud ?? acme.did,
    cmd: overrides.cmd ?? 'invoice/read',
    on: overrides.on ?? RESOURCE,
    prf: envelopeDigest(chain[chain.length - 1] as never),
    args,
    iat: NOW + 10,
    ttlSeconds: 60,
  });
  return {
    invocation,
    headers: {
      'x-agent-delegation': encodeToken(chain),
      'x-agent-invocation': encodeToken(invocation),
      'content-type': 'application/json',
    },
  };
}

// ---------------------------------------------------------------------------

describe('status mapping', () => {
  it('separates "who are you" from "you may not"', () => {
    // Collapsing these would tell a caller to retry with fresh credentials
    // when no credential would help.
    assert.equal(statusForCode('SIGNATURE_INVALID'), 401);
    assert.equal(statusForCode('INVOCATION_EXPIRED'), 401);
    assert.equal(statusForCode('DELEGATION_ROOT_UNTRUSTED'), 403);
    assert.equal(statusForCode('DELEGATION_ABILITY_DENIED'), 403);
    assert.equal(statusForCode('INVOCATION_ARGS_MISMATCH'), 403);
    assert.equal(statusForCode('INVOCATION_REPLAYED'), 409);
  });
});

describe('express middleware over real HTTP', () => {
  let server: ReturnType<express.Express['listen']>;
  let base: string;
  let nonces: InMemoryNonceStore;
  let consumption: InMemoryConsumptionLedger;
  let handlerCalls: number;
  let lastContext: unknown;

  before(async () => {
    const app = express();
    app.use(express.json());

    nonces = new InMemoryNonceStore();
    consumption = new InMemoryConsumptionLedger();

    app.use(
      '/v1',
      createAddMiddleware({
        signer: acme,
        trustedRoots: [acme.did],
        nonceStore: nonces,
        ledger: consumption,
        autoReceipt: true,
        consume: { invocations: 1, spend: { currency: 'USD', amountMinor: 40 } },
        now: () => NOW + 15,
      }) as unknown as express.RequestHandler,
    );

    app.post('/v1/invoice', (request, response) => {
      handlerCalls += 1;
      lastContext = addContext(request as never);
      response.json({ ok: true, id: (request.body as { id: number }).id });
    });

    app.post('/v1/boom', () => {
      throw new Error('handler exploded');
    });

    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => resolve());
    });
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  beforeEach(() => {
    handlerCalls = 0;
    nonces.reset();
    consumption.reset();
  });

  it('rejects a request with no credentials, in problem+json', async () => {
    const response = await fetch(`${base}/v1/invoice`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: 42 }),
    });

    assert.equal(response.status, 401);
    assert.match(response.headers.get('content-type') ?? '', /application\/problem\+json/);

    const problem = (await response.json()) as Record<string, unknown>;
    assert.equal(problem['code'], 'ADD_CREDENTIALS_MISSING');
    assert.equal(problem['status'], 401);
    assert.equal(handlerCalls, 0, 'the handler must not run');
  });

  it('admits a valid request and exposes the verified context', async () => {
    const chain = await chainFor();
    const args = { id: 42 };
    const { headers } = await credentials(chain, args);

    const response = await fetch(`${base}/v1/invoice`, {
      method: 'POST',
      headers,
      body: JSON.stringify(args),
    });

    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true, id: 42 });
    assert.equal(handlerCalls, 1);

    const context = lastContext as { clientDid: string; ability: string; rootDid: string };
    assert.equal(context.clientDid, client.did);
    assert.equal(context.rootDid, acme.did);
    assert.equal(context.ability, 'invoice/read');
  });

  it('returns a verifiable acknowledgment naming the invocation', async () => {
    const chain = await chainFor();
    const args = { id: 42 };
    const { invocation, headers } = await credentials(chain, args);

    const response = await fetch(`${base}/v1/invoice`, {
      method: 'POST',
      headers,
      body: JSON.stringify(args),
    });

    const ackToken = response.headers.get(HEADER_ACK);
    assert.ok(ackToken?.startsWith('add1.'));

    const ack = await verifyAck(decodeToken(ackToken), { now: NOW + 20 });
    assert.equal(ack.issuer, acme.did);
    assert.equal(ack.payload.inv, envelopeDigest(invocation as never));
    assert.equal(ack.payload.aud, client.did);
  });

  it('acknowledges even when the handler throws', async () => {
    const chain = await chainFor();
    const args = { id: 1 };
    const { headers } = await credentials(chain, args, client);

    const response = await fetch(`${base}/v1/boom`, {
      method: 'POST',
      headers,
      body: JSON.stringify(args),
    });

    // The acknowledgment is attached before the handler runs precisely so a
    // failure still leaves the client able to evidence it.
    assert.equal(response.status >= 500, true);
    assert.ok(response.headers.get(HEADER_ACK)?.startsWith('add1.'));
  });

  it('returns a receipt that grades mutual against the client’s own', async () => {
    const chain = await chainFor();
    const args = { id: 42 };
    const { invocation, headers } = await credentials(chain, args);

    const response = await fetch(`${base}/v1/invoice`, {
      method: 'POST',
      headers,
      body: JSON.stringify(args),
    });

    const receiptToken = response.headers.get(HEADER_RECEIPT);
    assert.ok(receiptToken?.startsWith('add1.'), 'autoReceipt should attach a receipt');

    const providerReceipt = decodeToken(receiptToken);
    const verified = await verifyReceipt(providerReceipt, { now: NOW + 30 });
    assert.equal(verified.issuer, acme.did);
    assert.equal(verified.payload.sub, client.did);
    assert.equal(verified.payload.outcome, 'success');

    // The client files its own account of the same interaction.
    const { issueReceipt } = await import('@agentmesh/trust');
    const clientReceipt = await issueReceipt(client, {
      sub: acme.did,
      inv: envelopeDigest(invocation as never),
      cmd: 'invoice/read',
      on: RESOURCE,
      outcome: 'success',
      at: NOW + 20,
      iat: NOW + 20,
    });

    const ledger = new InMemoryAttestationLedger();
    const ack = decodeToken(response.headers.get(HEADER_ACK)!);
    for (const receipt of [clientReceipt, providerReceipt]) {
      await ledger.record(receipt, { invocation, ack, now: NOW + 40 });
    }

    const entries = await ledger.interaction(envelopeDigest(invocation as never));
    assert.equal(entries.length, 2);
    assert.ok(entries.every((entry) => entry.grade === 'mutual'), 'both parties agree');
  });

  it('refuses a body that does not match the signed argument digest', async () => {
    const chain = await chainFor();
    const { headers } = await credentials(chain, { id: 42 });

    // Signed for invoice 42, sent for invoice 99.
    const response = await fetch(`${base}/v1/invoice`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ id: 99 }),
    });

    assert.equal(response.status, 403);
    assert.equal(((await response.json()) as Record<string, unknown>)['code'], 'INVOCATION_ARGS_MISMATCH');
    assert.equal(handlerCalls, 0);
  });

  it('refuses a replayed invocation with 409', async () => {
    const chain = await chainFor();
    const args = { id: 42 };
    const { headers } = await credentials(chain, args);

    const first = await fetch(`${base}/v1/invoice`, {
      method: 'POST',
      headers,
      body: JSON.stringify(args),
    });
    assert.equal(first.status, 200);

    const replay = await fetch(`${base}/v1/invoice`, {
      method: 'POST',
      headers,
      body: JSON.stringify(args),
    });
    assert.equal(replay.status, 409);
    assert.equal(((await replay.json()) as Record<string, unknown>)['code'], 'INVOCATION_REPLAYED');
  });

  it('refuses a chain rooted somewhere it does not trust', async () => {
    const rogueRoot = createSigner(generateKeyPair());
    const rogueChain = [
      await issueDelegation(rogueRoot, {
        aud: client.did,
        can: ['invoice/read'],
        on: 'https://api.acme.example/invoices/*',
        iat: NOW,
        ttlSeconds: 3600,
      }),
    ];
    const args = { id: 42 };
    const { headers } = await credentials(rogueChain, args);

    const response = await fetch(`${base}/v1/invoice`, {
      method: 'POST',
      headers,
      body: JSON.stringify(args),
    });

    assert.equal(response.status, 403);
    assert.equal(((await response.json()) as Record<string, unknown>)['code'], 'DELEGATION_ROOT_UNTRUSTED');
  });

  it('refuses an invocation addressed to a different service', async () => {
    const chain = await chainFor();
    const args = { id: 42 };
    const { headers } = await credentials(chain, args, client, { aud: stranger.did });

    const response = await fetch(`${base}/v1/invoice`, {
      method: 'POST',
      headers,
      body: JSON.stringify(args),
    });

    assert.equal(response.status, 401);
    assert.equal(
      ((await response.json()) as Record<string, unknown>)['code'],
      'INVOCATION_AUDIENCE_MISMATCH',
    );
  });

  it('refuses an invocation not signed by the chain holder', async () => {
    const chain = await chainFor();
    const args = { id: 42 };
    // The chain grants to `client`, but `stranger` signs the invocation.
    const { headers } = await credentials(chain, args, stranger);

    const response = await fetch(`${base}/v1/invoice`, {
      method: 'POST',
      headers,
      body: JSON.stringify(args),
    });

    assert.equal(response.status, 401);
    assert.equal(
      ((await response.json()) as Record<string, unknown>)['code'],
      'INVOCATION_HOLDER_MISMATCH',
    );
  });

  it('enforces the chain budget across requests', async () => {
    const chain = await chainFor(client, [budget('USD', 50)]);

    // Each request consumes 40 minor units; the second exceeds 50.
    for (const [index, expected] of [200, 403].entries()) {
      const args = { id: 100 + index };
      const { headers } = await credentials(chain, args);
      const response = await fetch(`${base}/v1/invoice`, {
        method: 'POST',
        headers,
        body: JSON.stringify(args),
      });
      assert.equal(response.status, expected, `request ${index} should be ${expected}`);
      if (expected === 403) {
        assert.equal(
          ((await response.json()) as Record<string, unknown>)['code'],
          'DELEGATION_CAVEAT_FAILED',
        );
      }
    }
  });
});

describe('fetch handler wrapper', () => {
  it('verifies, acknowledges, and receipts a Request/Response handler', async () => {
    const chain = await chainFor();
    const args = { id: 42 };
    const { invocation, headers } = await credentials(chain, args);

    const handler = withAddVerification(
      async (_request, context) =>
        new Response(JSON.stringify({ seenClient: context.clientDid }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      {
        signer: acme,
        trustedRoots: [acme.did],
        nonceStore: new InMemoryNonceStore(),
        ledger: new InMemoryConsumptionLedger(),
        autoReceipt: true,
        now: () => NOW + 15,
      },
    );

    const response = await handler(
      new Request('https://api.acme.example/v1/invoice', {
        method: 'POST',
        headers,
        body: JSON.stringify(args),
      }),
    );

    assert.equal(response.status, 200);
    assert.deepEqual(await response.clone().json(), { seenClient: client.did });

    const ack = await verifyAck(decodeToken(response.headers.get(HEADER_ACK)!), { now: NOW + 20 });
    assert.equal(ack.payload.inv, envelopeDigest(invocation as never));

    const receipt = await verifyReceipt(decodeToken(response.headers.get(HEADER_RECEIPT)!), {
      now: NOW + 30,
    });
    assert.equal(receipt.payload.outcome, 'success');
  });

  it('acknowledges a response even when the handler throws', async () => {
    const chain = await chainFor();
    const args = { id: 42 };
    const { headers } = await credentials(chain, args);

    const handler = withAddVerification(
      () => {
        throw new Error('handler exploded');
      },
      {
        signer: acme,
        trustedRoots: [acme.did],
        nonceStore: new InMemoryNonceStore(),
        ledger: new InMemoryConsumptionLedger(),
        autoReceipt: true,
        now: () => NOW + 15,
      },
    );

    const response = await handler(
      new Request('https://api.acme.example/v1/invoice', {
        method: 'POST',
        headers,
        body: JSON.stringify(args),
      }),
    );

    assert.equal(response.status, 500);
    assert.ok(response.headers.get(HEADER_ACK));

    // The provider's own record says it failed, rather than saying nothing.
    const receipt = await verifyReceipt(decodeToken(response.headers.get(HEADER_RECEIPT)!), {
      now: NOW + 30,
    });
    assert.equal(receipt.payload.outcome, 'failure');
  });

  it('rejects missing credentials without invoking the handler', async () => {
    let called = false;
    const handler = withAddVerification(
      async () => {
        called = true;
        return new Response('{}');
      },
      { signer: acme, trustedRoots: [acme.did], nonceStore: new InMemoryNonceStore() },
    );

    const response = await handler(
      new Request('https://api.acme.example/v1/invoice', { method: 'POST', body: '{}' }),
    );

    assert.equal(response.status, 401);
    assert.equal(called, false);
  });
});
