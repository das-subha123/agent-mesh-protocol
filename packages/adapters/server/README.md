# @add-mesh/server

Provider-side middleware — part of the **ADD Protocol** (Agent Discovery, Delegation & Trust),
an open overlay for the Agentic Web that sits above A2A and MCP.

## Install

```bash
npm install @add-mesh/server
```

## Usage

```ts
app.use('/v1', createAddMiddleware({
  signer, trustedRoots: [acme.did], nonceStore, autoReceipt: true,
}));
```

A request reaches the handler only if its chain descends from a trusted root,
its invocation is signed by the chain's holder, its argument digest matches the
body received, and its nonce is unused. The acknowledgment is signed at accept
time, so it survives a handler that throws.

## Documentation

Full documentation, specifications, and runnable examples: [https://github.com/das-subha123/agent-mesh-protocol](https://github.com/das-subha123/agent-mesh-protocol)

Two implementations — TypeScript and Python — are developed together and
validated against the same normative test vectors, so envelopes produced by one
are byte-identical to the other.

## License

Apache-2.0
