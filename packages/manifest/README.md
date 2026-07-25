# @add-mesh/manifest

Signed agent manifests and exact-match discovery — part of the **ADD Protocol** (Agent Discovery, Delegation & Trust),
an open overlay for the Agentic Web that sits above A2A and MCP.

Specification: [ADD-DISCO-00](https://github.com/das-subha123/agent-mesh-protocol/blob/main/spec/add-disco-00.md)

## Install

```bash
npm install @add-mesh/manifest
```

## Usage

```ts
const resolved = await resolveManifestFromDomain('acme.example', { fetcher });
resolved.verifiedDomains;    // proven by HTTPS retrieval
resolved.unverifiedDomains;  // claimed, but not established
```

A signature never proves domain control. Verification takes the origin as an
explicit input and reports which claims it could and could not establish.

## Documentation

Full documentation, specifications, and runnable examples: [https://github.com/das-subha123/agent-mesh-protocol](https://github.com/das-subha123/agent-mesh-protocol)

Two implementations — TypeScript and Python — are developed together and
validated against the same normative test vectors, so envelopes produced by one
are byte-identical to the other.

## License

Apache-2.0
