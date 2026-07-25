# @add-mesh/delegation

Attenuable capability chains and invocation binding — part of the **ADD Protocol** (Agent Discovery, Delegation & Trust),
an open overlay for the Agentic Web that sits above A2A and MCP.

Specification: [ADD-DELEG-00](https://github.com/das-subha123/agent-mesh-protocol/blob/main/spec/add-deleg-00.md)

## Install

```bash
npm install @add-mesh/delegation
```

## Usage

```ts
const chain = await attenuateDelegation(agentA, [root], {
  aud: agentB.did,
  can: ['invoice/read'],
  on: 'https://api.example.com/invoices/42',
  ttlSeconds: 60,
});
```

Every link can only narrow what it received — widening is rejected at mint time
*and* at verification time. A chain alone is a bearer credential; pair it with
an invocation so the request is bound to the holder's key.

## Documentation

Full documentation, specifications, and runnable examples: [https://github.com/das-subha123/agent-mesh-protocol](https://github.com/das-subha123/agent-mesh-protocol)

Two implementations — TypeScript and Python — are developed together and
validated against the same normative test vectors, so envelopes produced by one
are byte-identical to the other.

## License

Apache-2.0
