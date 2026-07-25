# @add-mesh/core

Identity and signed envelopes — part of the **ADD Protocol** (Agent Discovery, Delegation & Trust),
an open overlay for the Agentic Web that sits above A2A and MCP.

Specification: [ADD-CORE-00](https://github.com/das-subha123/agent-mesh-protocol/blob/main/spec/add-core-00.md)

## Install

```bash
npm install @add-mesh/core
```

## Usage

```ts
import { generateSigner, signEnvelope, verifyEnvelope } from '@add-mesh/core';

const { keyPair, signer } = generateSigner();
const envelope = await signEnvelope(signer, 'add/delegation', { hello: 'world' });
const { issuer, payload } = await verifyEnvelope(envelope);
```

Ed25519 identities as `did:key`, RFC 8785 canonical JSON, and one signed
envelope type that every other layer reuses. Verification establishes only that
the holder of `iss`'s key signed this payload — **not** that they were entitled
to what it requests.

## Documentation

Full documentation, specifications, and runnable examples: [https://github.com/das-subha123/agent-mesh-protocol](https://github.com/das-subha123/agent-mesh-protocol)

Two implementations — TypeScript and Python — are developed together and
validated against the same normative test vectors, so envelopes produced by one
are byte-identical to the other.

## License

Apache-2.0
