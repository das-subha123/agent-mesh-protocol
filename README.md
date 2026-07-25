# ADD Protocol

**Agent Discovery, Delegation & Trust** — an open overlay protocol for the Agentic Web.

[![CI](https://github.com/das-subha123/agent-mesh-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/das-subha123/agent-mesh-protocol/actions/workflows/ci.yml)
[![Spec](https://img.shields.io/badge/spec-ADD%200.1-blue)](spec/)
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
| **Layer 2** — capability delegation & invocation | [ADD-DELEG-00](spec/add-deleg-00.md) | ✅ | ✅ |
| **Layer 1a** — manifests & exact-match discovery | [ADD-DISCO-00](spec/add-disco-00.md) | ✅ | ✅ |
| **Layer 3** — receipts & attestation | [ADD-TRUST-00](spec/add-trust-00.md) | ✅ | ✅ |
| **Layer 1b** — semantic ranking | planned | — | — |

The core ships first because all three layers reduce to the same two
operations: name an agent by a DID, and sign a structured statement it makes.
Delegation ships second because it is the only layer that is useful at N=1 —
two agents in one process can use it before any network of peers exists.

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

## Try it in three minutes

See all four layers complete one real task, then watch the protocol refuse five
things it should refuse:

```bash
git clone https://github.com/das-subha123/agent-mesh-protocol
cd agent-mesh-protocol && npm install
npm run demo
```

Scaffold your own agent — an Ed25519 identity and a signed `agent.json`:

```bash
npx add-mesh init --name "Invoice Agent" --domain acme.example --ability invoice/read
npx add-mesh inspect --file .well-known/agent.json
npx add-mesh dev          # local registry, verifier, and ledger on :4000
```

`inspect` reports what an artifact proves **and what it doesn't** — that a
delegation chain is a bearer credential until paired with an invocation, that a
signed manifest's domain claim is unverified until fetched over HTTPS from that
domain. It exits non-zero on a bad signature, so it works as a CI gate.

## Quickstart

### TypeScript

```bash
npm install @add-mesh/core
```

```ts
import { generateSigner, signEnvelope, verifyEnvelope } from '@add-mesh/core';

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
pip install add-mesh
```

```python
from add_mesh.core import generate_signer, sign_envelope, verify_envelope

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

### Delegating authority (Layer 2)

An agent grants a strict subset of what it holds. Every link can only narrow:

```ts
import { issueDelegation, attenuateDelegation, verifyChain, budget } from '@add-mesh/delegation';

// The owner grants Agent A read access to its invoices, capped at $5.
const root = await issueDelegation(ownerSigner, {
  aud: agentA.did,
  can: ['invoice/read', 'invoice/list'],
  on: 'https://api.example.com/invoices/*',
  ttlSeconds: 3600,
  caveats: [budget('USD', 500)],
});

// Agent A sub-delegates to Agent B — one invoice, one ability, 60 seconds.
const chain = await attenuateDelegation(agentASigner, [root], {
  aud: agentB.did,
  can: ['invoice/read'],
  on: 'https://api.example.com/invoices/42',
  ttlSeconds: 60,
});

// The service verifies against the root it trusts.
const grant = await verifyChain(chain, {
  trustedRoots: [owner.did],
  ability: 'invoice/read',
  resource: 'https://api.example.com/invoices/42',
  ledger,
});
```

Widening is structurally impossible — asking for `invoice/delete`, for
`invoice/*`, or for a resource outside the granted subtree is rejected at mint
time *and* at verification time.

A chain alone is a bearer credential, so anything valuable should also require
an **invocation**: the holder signs the specific request, binding the service,
command, resource, and a digest of the arguments. A stolen chain is then
useless without the holder's key.

```ts
const invocation = await issueInvocation(agentBSigner, {
  aud: service.did,
  cmd: 'invoice/read',
  on: 'https://api.example.com/invoices/42',
  prf: grant.proof,
  args: { invoiceId: 42 },
  ttlSeconds: 60,
});

await verifyInvocation(invocation, chain, {
  selfDid: service.did,
  trustedRoots: [owner.did],
  args: receivedArgs,   // digest must match what was signed
  nonceStore,           // enforces at-most-once
  ledger,
  consume: { invocations: 1, spend: { currency: 'USD', amountMinor: 25 } },
});
```

### Publishing and finding agents (Layer 1a)

An agent publishes a signed manifest at `https://<domain>/.well-known/agent.json`:

```ts
import { issueManifest, resolveManifestFromDomain } from '@add-mesh/manifest';

const manifest = await issueManifest(signer, {
  name: 'Acme Invoice Agent',
  domains: ['acme.example'],
  endpoints: [{ id: 'a2a-main', protocol: 'a2a', url: 'https://api.acme.example/a2a' }],
  capabilities: [{
    ability: 'invoice/read',                          // same grammar as delegation
    on: 'https://api.acme.example/invoices/*',
    endpoint: 'a2a-main',
    pricing: { currency: 'USD', amountMinor: 2, unit: 'call' },
  }],
  delegation: { required: true, roots: [owner.did], invocationRequired: true },
  ttlSeconds: 86400,
});
```

Capabilities use the **same ability and resource grammar as Layer 2**, so what
discovery returns is directly what delegation consumes — no translation step:

```ts
const found = await registry.find({ ability: 'invoice/read' });
const chain = await attenuateDelegation(mySigner, [myGrant], {
  aud: found[0].subject,
  can: ['invoice/read'],
  on: found[0].capabilities[0].on,
  ttlSeconds: 60,
});
```

**A signature never proves domain control.** Anyone can generate a key and sign
a manifest claiming `"domains": ["google.com"]` — it will verify perfectly,
because the signature only attests that the key's holder wrote those bytes.
Domain control comes from *where the manifest was retrieved*, so verification
takes the origin as an explicit input and reports claims it cannot establish:

```ts
const resolved = await resolveManifestFromDomain('acme.example', { fetcher });
resolved.verifiedDomains;    // ['acme.example']  — retrieved over HTTPS from it
resolved.unverifiedDomains;  // everything else it claimed
```

A manifest relayed by a registry or a peer verifies its *authorship* and
establishes **no** domain at all. Fetching is injected rather than built in, so
a client inside a private network supplies its own SSRF protections instead of
inheriting this library's.

### Recording what happened (Layer 3)

Discovery lets agents contact parties no human vetted. Receipts are how that
becomes an informed choice rather than a capped loss.

The provider acknowledges **at accept time**, before it knows the outcome — so
it cannot withhold acknowledgment strategically, and a later failure report
becomes checkable rather than merely alleged:

```ts
const ack = await issueAck(providerSigner, { inv: invocationDigest, aud: client.did });

const receipt = await issueReceipt(clientSigner, {
  sub: provider.did,
  inv: invocationDigest,
  ack: envelopeDigest(ack),
  cmd: 'invoice/read',
  on: 'https://api.example.com/invoices/42',
  outcome: 'success',
  latencyMs: 412,
  response: responseDigest(body),
});
```

Receipts are **graded by how corroborated they are**, because a signed claim
from a stranger who may never have contacted the subject is not evidence:

| Grade | What it proves |
|---|---|
| `unattested` | Someone signed a claim. The interaction may never have occurred. |
| `bound` | The issuer really did address this provider with this command. |
| `acknowledged` | The subject's own signature attests the interaction. |
| `mutual` | Both parties filed receipts and they agree. |
| `disputed` | Both parties filed and they contradict — positive weight nullified. |

**There is no global reputation score.** Whom to believe is a property of the
observer, not of the network, so scoring requires an explicit weighting policy
and refuses to run without one:

```ts
const score = scoreSubject(provider.did, await ledger.about(provider.did), {
  issuerWeight: weightTrustedIssuers([/* parties you have reason to trust */]),
});

score.verdict;     // 'scored' | 'insufficient-evidence'
score.lowerBound;  // Wilson 95% lower bound — rank on this, not on successRate
```

Ranking on the lower bound is what stops 1-of-1 outranking 998-of-1000: a
perfect record scores ≈0.21 at one observation, ≈0.72 at ten, ≈0.996 at a
thousand. And a newcomer returns `insufficient-evidence`, not a low score —
"we don't know" and "we know they're bad" are different conclusions.

**Read [§9 of the spec](spec/add-trust-00.md) before relying on this.** Receipts
do not prevent Sybil attacks, whitewashing, or collusion. The only real defence
is the weighting policy above.

## Using it from LangChain

Wrap an existing tool. It stays a LangChain tool — `instanceof` still holds, so
agent executors accept it unchanged:

```ts
import { wrapAddTool } from '@add-mesh/langchain';

const guarded = wrapAddTool(invoiceTool, {
  signer,                        // this agent's identity
  chain,                         // authority it already holds
  provider: acme.did,
  ability: 'invoice/read',
  resource: (input) => `https://api.acme.example/invoices/${input.id}`,
  budget: { currency: 'USD', amountMinor: 40 },   // $0.40 — integer minor units
  ledger,                                          // signed receipt per call
  enforce: { trustedRoots: [acme.did], consumption },
});

await guarded.invoke({ id: 42 });   // called exactly as before
```

```python
from add_mesh.adapters.langchain import GuardOptions, Budget, wrap_add_tool

guarded = wrap_add_tool(invoice_tool, GuardOptions(
    signer=signer, chain=chain, provider=acme_did,
    ability="invoice/read",
    resource=lambda i: f"https://api.acme.example/invoices/{i['id']}",
    budget=Budget("USD", 40),
))
```

Run it: `npm run demo:langchain`.

CrewAI works the same way, over its own call convention:

```python
from add_mesh.adapters.crewai import GuardOptions, Budget, wrap_add_tool

guarded = wrap_add_tool(read_invoice_tool, GuardOptions(
    signer=signer, chain=chain, provider=acme_did,
    ability="invoice/read",
    resource=lambda args: f"https://api.acme.example/invoices/{args['id']}",
    budget=Budget("USD", 40),
))

guarded.run(id=42)   # called exactly as before
```

Adding CrewAI required **no protocol change and no change to the guarded-call
core** — a LangChain tool takes one input object, a CrewAI tool takes keyword
arguments, and mapping between them is the entire adapter. CrewAI is Python
only; the `crewai` package on npm is an unmaintained third-party port, not the
framework.

**Budgets are integer minor units of an ISO 4217 currency.** `$0.05` is
`{ currency: 'USD', amountMinor: 5 }`. A float is rejected at the boundary, and
`budgetFromMajor('USD', 0.05)` converts before any envelope exists — binary
floating point cannot represent decimal currency exactly, and a signed
authorization is the last place a rounding discrepancy belongs.

**What the wrapper enforces locally, whatever the service does:** authority
narrowed to one ability on one concrete resource, spend capped *before* the call
is made, and a signed receipt for every attempt including the failures.

**What it cannot do alone:** make an indifferent service honour any of it. That
needs the provider to verify — `add-mesh dev` is a local one that does. The
adapter is the client half, and says so rather than implying more.

The adapter imports nothing from LangChain at runtime, so it adds no
dependencies and does not churn with LangChain releases. It is verified against
the real `@langchain/core` and `langchain-core` in CI.

## Enforcing it on the provider side

One middleware turns an ordinary service into one that verifies:

```ts
import { createAddMiddleware, addContext } from '@add-mesh/server';

app.use('/v1', createAddMiddleware({
  signer: acme,
  trustedRoots: [acme.did],   // required — no default trusts everyone
  nonceStore,
  ledger,
  autoReceipt: true,
}));

app.post('/v1/invoice', (req, res) => {
  addContext(req).clientDid;   // verified, not asserted
  res.json({ total: 1999 });
});
```

```python
app.add_middleware(ADDVerificationMiddleware, options=ProviderOptions(
    signer=acme, trusted_roots=[acme.did], nonce_store=nonces,
), auto_receipt=True)
```

A request reaches the handler only if its chain descends from a trusted root,
its invocation is signed by the chain's holder, its **argument digest matches
the body actually received**, and its nonce has not been seen. Anything else
gets an RFC 7807 problem document — `401` when fresh credentials might help,
`403` when they would not, `409` for a replay.

**The acknowledgment is signed at accept time, before the handler runs** — so it
reaches the client even if the handler throws or hangs. That ordering is the
whole point (ADD-TRUST-00 §3.1): a provider that only signs completed work
leaves its own failures unrecorded and its clients unable to evidence them.

See the loop close, client and server together: `npm run demo:closed-loop`.

Bindings for Express/connect, fetch handlers (Deno, Bun, Workers, Next.js), and
ASGI (FastAPI, Starlette). None of them import the framework — a request and a
response are structural, so there is no dependency to churn.

## Repository layout

```
spec/                    Normative specifications (RFC-style)
test-vectors/            Normative cross-language conformance vectors
packages/core/           @add-mesh/core        — identity and envelopes
packages/delegation/     @add-mesh/delegation  — capability chains
packages/manifest/       @add-mesh/manifest    — manifests and registries
packages/trust/          @add-mesh/trust       — receipts and attestation
packages/cli/            @add-mesh/cli         — add-mesh command line tool
packages/adapters/       @add-mesh/langchain   — client-side framework adapters
                         @add-mesh/server      — provider-side middleware
python/                  add-mesh               — all layers, plus langchain
                                                  and crewai adapters
examples/end-to-end/     Runnable, asserted walkthrough of all four layers
examples/langchain/      Guarding a real LangChain tool
examples/closed-loop/    Guarded client calling an enforcing server
scripts/                 Vector generation, crypto validation, interop harness
```

## Conformance

Test vectors are normative. An implementation conforms to ADD-CORE-00 if it
reproduces every expected value in `test-vectors/core/` byte for byte and
reports the specified error code for each negative vector.

```bash
npm install
npm test          # TypeScript conformance suite, plus the end-to-end walkthrough
npm run test:py   # Python conformance suite
npm run interop   # sign in each language, verify in the other
npm run validate  # Ed25519 vs RFC 8032 vectors and Node/OpenSSL
npm run demo      # the walkthrough on its own
```

`interop` is the check that matters most: it re-signs each payload with the
producing implementation's key and asserts the signatures are byte-identical,
rather than merely that each side accepts the other's output.

## Security

[`docs/SECURITY_SPEC.md`](docs/SECURITY_SPEC.md) is the threat model and audit
boundary map: the primitives assumed, the invariants argued and where each is
enforced, and — at length — what this protocol **does not** protect against.

Read that section before deploying anything. Sybil attacks, whitewashing,
collusion, and root-key compromise are not mitigated, and the document says so
in those words. It also records that nothing here has been reviewed by anyone
other than its author.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The short version: the specification is
the primary artifact, test vectors are generated rather than hand-edited, and a
change to the wire format needs the spec, the vectors, and **both**
implementations in the same pull request.

## License

Apache-2.0. See [LICENSE](LICENSE).
