# @add-mesh/langchain

Client-side adapter for LangChain — part of the **ADD Protocol** (Agent Discovery, Delegation & Trust),
an open overlay for the Agentic Web that sits above A2A and MCP.

## Install

```bash
npm install @add-mesh/langchain
```

## Usage

```ts
const guarded = wrapAddTool(invoiceTool, {
  signer, chain, provider: acme.did,
  ability: 'invoice/read',
  resource: (input) => `https://api.example.com/invoices/${input.id}`,
  budget: { currency: 'USD', amountMinor: 40 },   // integer minor units
});
```

Imports nothing from LangChain at runtime, so it adds no dependency and does
not churn with releases. Enforces narrowing, budgets, and receipts **locally**;
making a service honour them requires the provider to verify.

## Documentation

Full documentation, specifications, and runnable examples: [https://github.com/das-subha123/agent-mesh-protocol](https://github.com/das-subha123/agent-mesh-protocol)

Two implementations — TypeScript and Python — are developed together and
validated against the same normative test vectors, so envelopes produced by one
are byte-identical to the other.

## License

Apache-2.0
