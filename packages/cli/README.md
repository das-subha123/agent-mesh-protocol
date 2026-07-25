# @add-mesh/cli

Command line tool for the ADD Protocol — part of the **ADD Protocol** (Agent Discovery, Delegation & Trust),
an open overlay for the Agentic Web that sits above A2A and MCP.

## Install

```bash
npm install @add-mesh/cli
```

## Usage

```bash
npx add-mesh init --name "Invoice Agent" --domain acme.example
npx add-mesh inspect --file .well-known/agent.json
npx add-mesh dev
```

`inspect` reports what an artifact proves **and what it doesn't**, and exits
non-zero on a bad signature so it works as a CI gate.

## Documentation

Full documentation, specifications, and runnable examples: [https://github.com/das-subha123/agent-mesh-protocol](https://github.com/das-subha123/agent-mesh-protocol)

Two implementations — TypeScript and Python — are developed together and
validated against the same normative test vectors, so envelopes produced by one
are byte-identical to the other.

## License

Apache-2.0
