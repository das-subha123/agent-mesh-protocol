# ADD-Mesh — Security Specification and Threat Model

**Status:** Audit candidate, unreviewed
**Covers:** ADD 0.1 (`ADD-CORE-00`, `ADD-DELEG-00`, `ADD-DISCO-00`, `ADD-TRUST-00`)
**Audience:** external cryptographic and security reviewers

---

## 0. What this document is, and what it is not

This is a **boundary map for reviewers**, not a security claim.

Every specification, every line of both implementations, and every test vector in
this repository was written by a single author and reviewed by nobody else. The
extensive test suite establishes that the implementations agree with each other
and with the author's stated intent. It establishes nothing about whether that
intent was correct. Those are different properties, and only the second one
matters for the guarantees below.

This document exists so that a reviewer does not spend the first day of an
engagement reverse-engineering what was meant. It states the assumptions, names
the invariants, points at where each is enforced, and — at length in §5 and §6 —
sets out what is deliberately not protected against.

Two words are used carefully and should be read literally:

- **Argued** — the reasoning is written down and the behaviour is pinned by test
  vectors. This is the strongest claim made anywhere in this document.
- **Proved** — a machine-checked proof exists. **Nothing here is proved.** No
  formal verification, model checking, or symbolic analysis has been performed.

If you find prose elsewhere in this repository that overstates a guarantee
relative to this document, this document is correct and the prose is a bug.

---

## 1. Cryptographic primitives and assumptions

### 1.1 Primitives

| Purpose | Algorithm | Where |
|---|---|---|
| Signature | Ed25519, PureEdDSA, no pre-hash ([RFC 8032] §5.1) | every envelope |
| Digest | SHA-256 ([FIPS 180-4]) | envelope, argument, and response digests |
| Canonical form | JCS ([RFC 8785]) | signing input |
| Identity | `did:key`, multicodec `0xED 0x01` | every `iss`, `aud`, `sub` |

There is exactly one signature suite. Algorithm agility is deliberately absent
at this version: a negotiable suite list is a downgrade surface, and a single
mandatory algorithm keeps conformance testable. The cost is that any future
migration is a version bump, not a negotiation.

### 1.2 Implementation dependencies

| | TypeScript | Python |
|---|---|---|
| Ed25519 | `@noble/ed25519` 3.x | `cryptography` (OpenSSL) |
| SHA-256 | `@noble/hashes` 2.x | `hashlib` |
| Randomness | `crypto.getRandomValues` | `secrets` / OS CSPRNG |

**The two implementations use different Ed25519 libraries.** This is the single
most likely source of a divergence that the ordinary interop suite would not
catch, because that suite only ever exchanges honestly-produced signatures.

`scripts/edge-signatures.{mjs,py}` exists specifically for this, and runs in CI
as `npm run interop:edge`. It compares the two implementations on six
deliberately malformed inputs:

| Case | Both implementations |
|---|---|
| valid signature (control) | accept |
| non-canonical `S` (`S + L`) | reject |
| `S` with the high bit set | reject |
| small-order public key (all zero) | reject |
| small-order public key (order 8) | reject |
| all-zero signature | reject |

They agree on all six, including the small-order cases where [RFC 8032] and
[ZIP-215] differ most. **This is an empirical result on six cases, not a proof
of equivalence.** A reviewer with a fuller edge-case corpus — the "It's 255:19AM"
vectors, for instance — would be adding real value by running it against both.

### 1.3 Assumptions inherited, not verified

The following are assumed and were not independently checked:

- Ed25519 provides EUF-CMA security at the standard 128-bit level.
- SHA-256 is collision- and preimage-resistant.
- `@noble/ed25519` and OpenSSL correctly implement [RFC 8032].
- The platform CSPRNG is not predictable.
- JCS canonicalization is injective over the value space ADD permits.

The last one is load-bearing and worth a reviewer's attention: if two distinct
payloads canonicalize identically, a signature over one is a signature over the
other. §3.2 sets out what is done about it.

---

## 2. Threat model

### 2.1 Attacker capabilities assumed

The attacker may:

- observe, modify, drop, reorder, and replay any message on the network;
- generate unlimited `did:key` identities at no cost;
- operate services and agents that participate honestly in the protocol;
- present any bytes to any verifier, in any order, at any rate;
- choose the contents of any field they are permitted to author.

### 2.2 Attacker capabilities assumed absent

The attacker may **not**:

- break Ed25519 or SHA-256;
- read a private key from an honest party's memory;
- compromise the TLS certificate authority chain (§5.4 depends on this);
- control an honest verifier's clock beyond its configured skew tolerance.

### 2.3 Security goals

| Goal | Layer | Argued in |
|---|---|---|
| An envelope's payload is attributable to its `iss` | CORE | §3.1 |
| A delegation chain cannot widen authority | DELEG | §3.3 |
| A credential cannot be exercised by a non-holder | DELEG | §3.4 |
| An invocation cannot be replayed | DELEG | §3.5 |
| A domain claim requires domain control | DISCO | §3.6 |
| A receipt cannot fabricate an interaction | TRUST | §3.7 |

---

## 3. Invariants, and where they are enforced

Each invariant states the property, the argument for it, the enforcement point,
and the negative test that would fail if it broke.

### 3.1 Signature binding

**Property.** A verified envelope establishes that the holder of the private key
for `iss` produced this exact `payload`, `typ`, and `iat`.

**Argument.** The signing input is `UTF8("ADD/0.1:envelope\n") || UTF8(JCS(E))`
where `E` is the envelope minus `sig`. The domain tag prevents a signature
minted here from being replayed into another protocol that signs the same bytes
with the same long-lived key. `JCS` makes the input reproducible from a parsed
object in any language.

**Enforced.** `envelopeSigningInput` / `envelope_signing_input`
(`packages/core/src/envelope.ts`, `python/src/add_mesh/core/envelope.py`).

**Unknown top-level fields are rejected**, not ignored. The signing input
enumerates its fields, so an unrecognized top-level member would be
*unauthenticated data inside an authenticated message*. A downstream reader
plucking it from a "verified" envelope would be reading attacker-controlled
input. → `test-vectors/core/envelope-invalid.json`, case *"unknown top-level
field is unauthenticated"*.

**Verification is not authorization.** A valid signature says nothing about
entitlement. Reviewers should check that no code path treats `verifyEnvelope`
success as permission.

### 3.2 Canonicalization injectivity

**Property.** Two distinct ADD payloads do not produce the same signing input.

**Argument.** JCS is injective over its value space given three additional
constraints ADD imposes: non-finite numbers are rejected rather than coerced to
`null`; `-0` normalizes to `0`; object keys are ordered by UTF-16 code unit.
Without the first, `NaN` and `Infinity` would both serialize as `null` and
collapse distinct payloads onto one signature.

**Enforced.** `canonicalize` in both languages.

**Known sharp edge.** Numbers are IEEE-754 doubles, so integers beyond 2^53 lose
precision identically in both implementations. Two payloads differing only above
that threshold can canonicalize identically. This is inherited from JCS and is
documented rather than fixed. **A reviewer should decide whether ADD ought to
reject such values outright.**

**Cross-language risk.** Two places where a naive port diverges silently:
ECMAScript number formatting (`1e-7` not `1e-07`, `1` not `1.0`), and UTF-16
key ordering (which disagrees with code-point ordering for non-BMP characters).
Both are pinned by vectors in `test-vectors/core/jcs.json`.

### 3.3 Monotonic narrowing

**Property.** For a chain `c[0..n]`, the authority of `c[i]` is a subset of
`c[i-1]`, for abilities, resources, time, and caveats.

**Argument, per dimension:**

- **Abilities.** `permitsAbility(g, r)` is true only when `g == "*"`, `g == r`, or
  `g` is `ns/*` and `r` starts with `ns/`. The compared prefix retains the
  slash, so `ns/*` cannot reach `nsother/…`. Nothing else permits — in
  particular `ns/read` does not permit `ns/read-all`, and matching is
  case-sensitive.
- **Resources.** Same shape, and comparison is **byte-for-byte with no URI
  normalization**. Normalizing would let a verifier and an issuer disagree about
  what a grant covers, which is a classic authorization bypass.
- **Time.** The effective window is the *intersection*: `nbf = max(nbf_i)`,
  `exp = min(exp_i)`. A child claiming a longer window changes nothing.
- **Caveats.** The effective set is the *union*, with the minimum governing for
  numeric limits. A child stating a larger budget than its parent widens
  nothing, so caveat escalation is arithmetically impossible rather than
  checked.

**Enforced.** `packages/delegation/src/matching.ts`, `chain.ts` steps 5–7;
`python/src/add_mesh/delegation/{matching,chain}.py`.

**Negative tests.** `test-vectors/deleg/matching.json` (12 ability cases, 11
resource cases, including `/docs/*` not reaching `/docsecret`, no host case
folding, and no percent-decoding), and `chain-invalid.json` cases
*"ability escalation"*, *"child widens a concrete grant to a wildcard"*,
*"resource escalation"*.

**Reviewer note.** The matching predicates are the entire authorization surface
of the delegation layer. If either is too generous by one case, every chain in
the system is too generous. They are deliberately written to be exhaustively
enumerable rather than clever, and they are the first thing worth reading.

### 3.4 Proof of possession

**Property.** A delegation chain alone does not authorize action; the presenter
must prove they hold the key the chain names.

**Argument.** A chain is a bearer credential — anyone who intercepts it can
present it. An invocation is signed by the holder and binds the service (`aud`),
the ability (`cmd`), the resource (`on`), a digest of the arguments (`args`), and
the chain (`prf`). A verifier checks that the invocation's `iss` equals the
chain's final `aud`.

**Enforced.** `verifyInvocation` steps 3–4;
`packages/adapters/server/src/verify.ts` for the HTTP path.

**Argument binding is checked, not decorative.** If `args` is present the
verifier recomputes the digest from the body it actually received. Omitting that
check would let an attacker swap the request body while the signature still
verified. → `INVOCATION_ARGS_MISMATCH`, tested over real HTTP in both languages.

### 3.5 Replay resistance

**Property.** An invocation is accepted at most once.

**Argument.** ADD-CORE provides *no* replay protection; `iat` bounds how long a
replay stays fresh, but freshness is not uniqueness. At-most-once comes entirely
from a nonce store, which is therefore a required parameter rather than an
option.

**Enforced.** `NonceStore.claim`, called after every other check so a rejected
invocation does not burn its nonce.

**Fixed defect worth recording.** `InMemoryNonceStore` originally read the wall
clock while the verifier used an injected time, so it evicted entries the
verifier still considered live — silently re-permitting replays. `claim` now
takes the verifier's `now`. A reviewer should check any replacement store for
the same class of bug.

**Bounded state.** A verifier must retain each nonce until `exp` plus skew, so
it must cap the accepted `exp` horizon or the store grows without bound. The
middleware defaults to 300 seconds.

### 3.6 Domain binding

**Property.** A manifest's `domains` claim is only treated as established when
the manifest was retrieved over HTTPS from that domain.

**Argument.** A signature proves authorship, nothing more. Anyone can generate a
`did:key` and sign a manifest claiming `google.com`; it verifies perfectly.
Domain control comes from *where the document came from*. Only the conjunction —
valid signature **and** HTTPS retrieval from the claimed domain — binds a DID to
a domain.

**Enforced.** `originVerifiesDomain`; `verifyManifest` returns
`verifiedDomains` and `unverifiedDomains` separately rather than a boolean, and
takes the origin as a **required explicit input**. An API that verified without
being told the origin could not implement the rule and would return a "valid"
result callers would reasonably misread.

**Negative tests.** `test-vectors/disco/domain-binding.json` — 10 cases covering
lookalike (`evil-acme.test`), suffixed (`acme.test.attacker.net`), subdomain,
plaintext, registry-relayed, and peer-relayed origins. All fail.

**Depends on TLS.** This invariant rests entirely on certificate validation. A
compromised CA, or a client that skips verification, removes it completely.

### 3.7 Receipt corroboration

**Property.** A receipt's grade reflects how much it establishes, and an
uncorroborated receipt establishes almost nothing.

**Argument.** Grades are `unattested` → `bound` → `acknowledged` → `mutual`, with
`disputed` replacing whatever grade a contradicting pair would have held. To
grade above `unattested`, the verifier must hold the invocation and confirm the
issuer was a party to it, the subject is the *other* party, and the scope
matches.

**The symmetry.** A client's receipt is corroborated by the provider's
acknowledgment; a provider's receipt is corroborated by the *invocation*, which
the client signed. In both directions the rule is identical: the interaction
counts as confirmed exactly when the party being judged has signed something
attesting it took place.

**Acknowledgment timing is the load-bearing detail.** It is issued at accept
time, before the outcome is known, so it cannot be withheld strategically —
declining to acknowledge is declining to serve. Without it, a client's report
that a provider timed out is *unfalsifiable*: anyone can claim anything about
anyone. With it, the client holds the provider's own signature saying "we
accepted this".

**Dispute nullification, not penalty.** Contradicting receipts cause both to
count for nobody. Deciding who lied requires an adjudicator and this protocol
has none. Nullification also removes the incentive to manufacture disputes.

**Enforced.** `packages/trust/src/grading.ts`, `ledger.ts`;
`python/src/add_mesh/trust/`.

---

## 4. Fail-closed rules

Four places refuse rather than proceed. Each would invert the author's intent if
softened, and each is the kind of thing a reviewer should try to defeat.

| Rule | Why | Code |
|---|---|---|
| Unknown caveat type → reject | A caveat is a *restriction*; ignoring an unrecognized one converts a narrow grant into a broad one | `DELEGATION_CAVEAT_UNKNOWN` |
| Stateful caveat with no ledger → reject | An unenforceable budget is not a satisfied budget | `DELEGATION_CAVEAT_FAILED` |
| No default trusted roots | Every guarantee reduces to trusting `chain[0]`; a default accepting any root is no security at all | `verifyChain` requires `trustedRoots` |
| No default issuer weighting in scoring | Weighting strangers at 1 is trivially Sybil-gameable | `SCORING_POLICY_REQUIRED` |

**One deliberate exception.** DNS TXT parsing *ignores* unknown keys
(`ADD-DISCO-00` §3.2). A TXT record carries no authority — it is a pointer, and
every security decision happens after fetching and verifying what it points to,
so an unknown key there can grant nothing. This matches SPF, DKIM, and DNS-SD
practice. **A reviewer should confirm that reasoning holds.**

---

## 5. What this protocol does not protect against

This section is the reason the document exists. None of the following are
mitigated, and a deployment that assumes otherwise is misconfigured.

### 5.1 Sybil attacks

Identities are free. An attacker can generate any number of `did:key`s, have
them invoke its own service, acknowledge and receipt every interaction, and
manufacture an unlimited corpus of `mutual` receipts — every signature valid,
every interaction real, the conclusion still false.

Binding receipts to invocations raises the cost of fake *volume*. It does not
eliminate it: an attacker controlling a delegation root mints chains to its own
sock puppets for nothing.

The only defence is the issuer weighting policy, which is why scoring refuses to
run without one. **A deployment that weights unknown issuers positively is
trivially gameable, and no amount of cryptography here changes that.**

### 5.2 Whitewashing

An agent with a poor record generates a new `did:key` and starts clean.
`did:key` has no registration cost and no continuity. Mitigations are all
partial — weight by observed history length, treat unknown as unknown rather
than acceptable, or require a costly DID method for root identities.

### 5.3 Key compromise, and the absence of revocation

`did:key` has no revocation: the identifier *is* the key. A compromised key
cannot be rotated without becoming a different agent, and every unexpired
delegation to it is compromised. Short lifetimes are the only mitigation this
version provides.

**Root key compromise is total.** An attacker holding a root key mints arbitrary
authority over everything that root governs, and nothing downstream can detect
it.

### 5.4 Anything TLS does not give you

Domain binding (§3.6) rests entirely on certificate validation. A compromised
CA, a client that skips verification, or a corporate MITM proxy removes it.

### 5.5 Server-side request forgery

Resolving a manifest means fetching an attacker-influenced URL, and following
`endpoints[].url` means doing it again. **The library does not fetch anything**
— fetching is injected, precisely so a caller inside a private network supplies
its own protections rather than inheriting the library's. A deployment that
passes an unprotected fetcher has an SSRF vector pointed at its own
infrastructure.

### 5.6 Collusion and reciprocal boosting

Two agents interacting genuinely and repeatedly, honestly attesting each other,
accumulate `mutual` receipts indefinitely. Detecting this requires graph
analysis over who attests whom, which is out of scope.

### 5.7 Extortion

A client can threaten a negative receipt to extract concessions. Dispute
nullification blunts this — the provider contradicts and the interaction counts
for no one — but does not eliminate the leverage.

### 5.8 Privacy

Receipts name both parties, a capability, and a resource. A published corpus
reveals who transacts with whom, how often, and for what. Manifests publish
capabilities, endpoints, and prices to anyone who asks.

### 5.9 Metering and settlement

`add/budget` expresses a cap; enforcing it requires a ledger the protocol does
not provide, and the reference `InMemoryConsumptionLedger` is single-process
only. **A multi-process deployment using it grants each process its own full
budget.** `settled` records an amount; nothing in ADD moves money.

### 5.10 Self-reported measurements

`latencyMs` and `settled` are asserted by whoever signed the receipt. A `mutual`
receipt shows the parties agreed on them. Nothing shows they are true.

---

## 6. Deliberate trade-offs

| Decision | Gained | Cost |
|---|---|---|
| One signature suite, no agility | No downgrade surface; testable conformance | Migration is a version bump |
| `did:key` only in core | Offline verification, no registry, useful at N=1 | No revocation, no rotation |
| Certificate chains, not macaroons | Verifiers need no shared secret, so cross-organization delegation works | Larger tokens; chain-length cost |
| JCS over a binary encoding | Any language can reproduce signed bytes; envelopes stay legible | IEEE-754 number sharp edge (§3.2) |
| Unknown envelope fields rejected | No unauthenticated data inside signed messages | Extensions must use `payload` |
| No global reputation score | Nothing centrally gameable | Every deployment must supply a policy |
| DNS TXT ignores unknown keys | Forward compatibility for pointers | Inconsistent with fail-closed elsewhere (§4) |
| Attenuate-to-self by default | Receipts accumulate under one identity | Credential is linkable to the agent |

---

## 7. Verification harness

Everything below runs from a clean checkout with `npm install`.

```bash
npm test              # 419 TypeScript tests + 3 asserted examples
npm run test:py       # 389 Python tests
npm run interop       # cross-language, all four layers + Ed25519 edge cases
npm run validate      # RFC 8032 vectors, and @noble vs Node/OpenSSL
npm run vectors       # regenerate every vector; must produce zero git diff
```

**Test vectors are normative.** `test-vectors/` is the specification's
executable half; where prose and a vector disagree, that is a specification bug.
The CI job *"Test vectors are reproducible"* regenerates them and fails on any
diff, so a behaviour change cannot land without the vectors moving with it.

**What the interop harness proves.** It re-signs each payload with the
producing implementation's key and asserts the signatures are **byte-identical**,
not merely mutually acceptable. Weaker checks pass while the two implementations
quietly disagree.

**What it does not prove.** It exchanges only honestly-produced messages. The
edge-case check (§1.2) exists because of that gap, and covers six cases.

---

## 8. Questions we would most like answered

An efficient review would prioritize these. They are ordered by how much the
author suspects them.

1. **Are the matching predicates (§3.3) exhaustively correct?** They are the
   whole authorization surface. Is there a `granted`/`requested` pair that
   permits more than intended?
2. **Is JCS canonicalization injective over everything ADD accepts?** Especially
   around the 2^53 boundary, and for strings containing lone surrogates.
3. **Do the two Ed25519 libraries agree beyond the six edge cases tested?** A
   fuller corpus run against both would be high value.
4. **Is the domain-binding conjunction (§3.6) complete?** Is there a retrieval
   path that sets an origin the caller did not actually observe?
5. **Does dispute nullification create a griefing vector?** A party that always
   contradicts makes every interaction count for nobody. Is the incentive
   analysis right?
6. **Is the ordering in `verifyInvocation` correct?** Specifically, is anything
   security-relevant done before the audience check, and does any failure path
   leak whether a nonce was previously seen?
7. **Does the acknowledgment-before-handler ordering hold under every framework
   binding?** It was silently broken under Starlette's error middleware until a
   test caught it; other frameworks may have the same shape.

---

## 9. Reporting

Security findings: open a GitHub security advisory at
`https://github.com/das-subha123/agent-mesh-protocol/security/advisories/new`,
or an issue for anything not sensitive.

There is no security team, no SLA, and no bug bounty. This is a
single-maintainer pre-1.0 project and should be treated as one.

---

## 10. References

- [RFC 8032] Edwards-Curve Digital Signature Algorithm (EdDSA)
- [RFC 8785] JSON Canonicalization Scheme
- [RFC 7807] Problem Details for HTTP APIs
- [FIPS 180-4] Secure Hash Standard
- [ZIP-215] Explicitly Defining and Modifying Ed25519 Validation Rules
- [DID-KEY] The did:key Method
- Chalkias, Efe, Weinberg, *"Taming the many EdDSAs"* (2020)
- Douceur, *"The Sybil Attack"* (IPTPS 2002)
