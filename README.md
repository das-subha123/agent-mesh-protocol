# ADD Protocol

**Agent Discovery, Delegation & Trust** — an open overlay protocol for the Agentic Web.

[![Spec](https://img.shields.io/badge/spec-ADD--CORE--00-blue)](spec/add-core-00.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

---

## The gap

Messaging standards for agents already exist. [A2A](https://a2a-protocol.org)
defines how agents pass tasks to each other; [MCP](https://modelcontextprotocol.io)
defines how an agent reaches its tools. Both assume you already know *which*
endpoint to talk to, that you're *allowed* to talk to it, and that it isn't
lying to you.

ADD is the overlay that answers those three questions.

```
┌───────────────────────────────────────────────────────────────────────┐
│                        ADD PROTOCOL (this repo)                       │
│                                                                       │
│   Layer 1 · Discovery    Semantic capability mesh — intent ➜ endpoint  │
│   Layer 2 · Delegation   Attenuable capability tokens — who may do X   │
│   Layer 3 · Attestation  Signed interaction receipts ➜ reputation      │
└───────────────────────────────────────────────────────────────────────┘
                    │                              │
                    ▼                              ▼
       ┌────────────────────────┐    ┌────────────────────────┐
       │      A2A PROTOCOL      │    │      MCP PROTOCOL      │
       │ (agent-to-agent tasks) │    │ (agent-to-tool context)│
       └────────────────────────┘    └────────────────────────┘
```

ADD does not replace A2A or MCP, and does not define its own transport. It
defines signed statements that travel alongside them.

## Status

Pre-release. The wire format is versioned `0.1` and may change until `1.0`.

| Layer | Spec | TypeScript | Python |
|---|---|---|---|
| **Core** — identity, canonicalization, signed envelopes | [ADD-CORE-00](spec/add-core-00.md) | ✅ | ✅ |
| **Layer 2** — capability delegation | planned | — | — |
| **Layer 1** — discovery & manifests | planned | — | — |
| **Layer 3** — attestation & reputation | planned | — | — |

The core ships first because all three layers reduce to the same two
operations: name an agent by a DID, and sign a structured statement it makes.

## Design commitments

**Offline verifiability.** Every core envelope verifies with no network access,
no registry, and no trusted third party — agents are named by
[`did:key`](https://w3c-ccg.github.io/did-method-key/), which embeds the public
key in the identifier. This is what makes the delegation layer useful between
two agents in a single process, before any network of peers exists.

**Two implementations, one spec.** A protocol with one implementation is a
library. TypeScript and Python are developed together and validated against the
same normative vectors in [`test-vectors/`](test-vectors/). Where the prose and a
vector disagree, that is a specification bug.

**One verification routine.** A delegation token, an agent manifest, and an
attestation receipt are the same envelope with a different `typ`. Adding a
message type costs a constant, not a new security review.

## Quickstart

### TypeScript

```bash
npm install @agentmesh/core
```

```ts
import { generateSigner, signEnvelope, verifyEnvelope } from '@agentmesh/core';

const { keyPair, signer } = generateSigner();
console.log(keyPair.did); // did:key:z6Mk...

const envelope = await signEnvelope(signer, 'add/delegation', {
  aud: 'did:key:z6MkSubAgent...',
  maxSpendUsd: 5,
  ttl: 1200,
});

const { issuer, payload } = await verifyEnvelope(envelope);
```

### Python

```bash
pip install agentmesh
```

```python
from agentmesh.core import generate_signer, sign_envelope, verify_envelope

key_pair, signer = generate_signer()
print(key_pair.did)  # did:key:z6Mk...

envelope = sign_envelope(signer, "add/delegation", {
    "aud": "did:key:z6MkSubAgent...",
    "maxSpendUsd": 5,
    "ttl": 1200,
})

result = verify_envelope(envelope)
```

The two produce byte-identical envelopes. Verification establishes only that
the holder of `iss`'s key signed this payload — **not** that they were entitled
to whatever it requests. Authorization is Layer 2's job.

## Repository layout

```
spec/                    Normative specifications (RFC-style)
test-vectors/            Normative cross-language conformance vectors
packages/core/           TypeScript reference implementation
python/                  Python reference implementation
scripts/                 Vector generation, crypto validation, interop harness
```

## Conformance

Test vectors are normative. An implementation conforms to ADD-CORE-00 if it
reproduces every expected value in `test-vectors/core/` byte for byte and
reports the specified error code for each negative vector.

```bash
npm install
npm test          # TypeScript conformance suite
npm run test:py   # Python conformance suite
npm run interop   # sign in each language, verify in the other
npm run validate  # Ed25519 vs RFC 8032 vectors and Node/OpenSSL
```

`interop` is the check that matters most: it re-signs each payload with the
producing implementation's key and asserts the signatures are byte-identical,
rather than merely that each side accepts the other's output.

## Contributing

The specification is the primary artifact; code follows it. Changes that alter
the wire format need a spec change, new test vectors, and both implementations
updated in the same pull request.

## License

Apache-2.0. See [LICENSE](LICENSE).
