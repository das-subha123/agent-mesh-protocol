# ADD-TRUST-00: Interaction Receipts and Attestation

**Protocol:** ADD (Agent Discovery, Delegation & Trust)
**Layer:** 3 — Trust and Attestation
**Version:** 0.1
**Status:** Draft
**Depends on:** [ADD-CORE-00](add-core-00.md), [ADD-DELEG-00](add-deleg-00.md)

---

## 1. Introduction

Discovery (ADD-DISCO) lets an agent find parties no human vetted. Delegation
(ADD-DELEG) caps what those parties can do. Neither tells an agent whether a
party is worth engaging at all.

This document specifies how agents produce a **verifiable record of what
happened** in an interaction, so that selection can be based on evidence rather
than on a budget cap and hope.

```
  ADD-DISCO ──▶ candidates          "who claims to do this?"
       │
  ADD-TRUST ──▶ evidence            "what actually happened last time?"
       │
  ADD-DELEG ──▶ bounded authority   "how much can they cost me if wrong?"
```

### 1.1 What this layer does not do

This document defines an **evidence format**, not a reputation score. It
deliberately does not define a global, protocol-level trust value, and §9 sets
out at length what receipts cannot establish. An implementer who reads only one
other section should read that one.

### 1.2 Requirements language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in [RFC 2119] and [RFC 8174] when, and only when, they
appear in all capitals.

### 1.3 Terminology

- **Client** — the agent that issued the invocation. The `iss` of an
  ADD-DELEG-00 §8 invocation.
- **Provider** — the agent the invocation was addressed to. Its `aud`.
- **Acknowledgment** — a provider's signed statement that it accepted an
  invocation, made before the outcome is known.
- **Receipt** — a party's signed statement about how an interaction turned out.
- **Subject** — the counterparty a receipt is about.
- **Scorer** — anything that consumes receipts to reach a judgement.

---

## 2. Why receipts are two envelopes, not one

An obvious design is a single receipt object carrying both parties' signatures.
This specification does not do that, for two reasons.

First, ADD-CORE's envelope carries exactly one signature over an enumerated set
of fields. A dual-signature object needs a second verification routine, and
every additional signature-checking code path is a place for a verification bug
to hide.

Second, and more seriously, a combined object makes "what did each party sign?"
ambiguous. If the client signs the same bytes the provider signed, the two
signatures are interchangeable and neither is bound to its signer's role. If the
client instead signs *over* the provider's signature, the format acquires an
ordering dependency and a signature-substitution surface.

Two envelopes, each signed by one party and each naming the same invocation
digest, carry identical information with neither problem. A "dual-signed
receipt" is then simply the pair — and the pair composes, because a party can
publish its half without waiting for the other.

---

## 3. Acknowledgments

An acknowledgment is an ADD-CORE envelope with `typ` set to `add/ack`, issued by
the **provider** when it accepts an invocation, **before the outcome is known**.

| Field | Type | Required | Description |
|---|---|---|---|
| `inv` | string | **yes** | ADD-CORE-00 §6.4 digest of the invocation being accepted. |
| `aud` | string | **yes** | DID of the client whose invocation this acknowledges. |
| `at` | number | **yes** | Acceptance time, integer seconds since the Unix epoch. |
| `meta` | object | no | Non-normative annotations. **MUST NOT** affect any decision. |

### 3.1 Why acknowledgment is separate from the outcome

A provider that signs only *completed* interactions signs only the ones that
went well. Its signature therefore selects for success, and a corpus of
provider-signed receipts systematically overstates provider quality.

The acknowledgment breaks that coupling. It is issued at accept time, when the
provider cannot yet know whether it will succeed, so it cannot be withheld
strategically — declining to acknowledge is declining to serve.

This matters most for failures. Without an acknowledgment, a client's report
that a provider timed out is unfalsifiable: any agent can claim any provider
failed it, having never contacted them. With one, the client holds the
provider's own signature saying *we accepted this request*, and the absence of a
completion becomes evidence rather than assertion.

Providers **SHOULD** acknowledge every invocation they accept. A provider that
does not is not violating this specification, but it forfeits the ability to
distinguish, in any later dispute, between requests it served and requests it
never received.

---

## 4. Receipts

A receipt is an ADD-CORE envelope with `typ` set to `add/receipt`, issued by
either party after an interaction concludes.

| Field | Type | Required | Description |
|---|---|---|---|
| `sub` | string | **yes** | DID of the counterparty this receipt is about. |
| `inv` | string | **yes** | Digest of the invocation (ADD-CORE-00 §6.4). |
| `ack` | string | no | Digest of the provider's acknowledgment, when held. |
| `cmd` | string | **yes** | Ability exercised. **MUST** satisfy ADD-DELEG-00 §3 and be concrete. |
| `on` | string | **yes** | Resource acted on. **MUST** satisfy ADD-DELEG-00 §4 and be concrete. |
| `outcome` | string | **yes** | One of §4.1. |
| `at` | number | **yes** | Conclusion time, integer seconds since the Unix epoch. |
| `latencyMs` | number | no | Observed latency in milliseconds. Non-negative safe integer. |
| `response` | string | no | Digest of the response body (§4.2). |
| `settled` | object | no | Amount actually settled: `currency`, `amountMinor` (§4.3). |
| `chain` | string | no | Digest of the delegation chain's root, when one was used. |
| `meta` | object | no | Non-normative annotations. **MUST NOT** affect any decision. |

A verifier **MUST** reject a receipt carrying any other member, with
`RECEIPT_MALFORMED`.

`sub` **MUST NOT** equal the envelope's `iss`. An agent cannot attest itself,
and a self-attestation is not a weak claim to be discounted — it is a
structurally meaningless one.

### 4.1 Outcomes

| Value | Meaning |
|---|---|
| `success` | The provider performed the requested work and returned a well-formed result. |
| `failure` | The provider responded, but reported or exhibited an error. |
| `timeout` | The provider accepted but did not respond within the client's deadline. |
| `refused` | The provider declined the request outright. |
| `invalid` | The provider responded, but the response was malformed or failed validation. |

Only `success` counts as positive evidence. `refused` is explicitly **not**
negative evidence about competence — a provider is entitled to decline — and
scorers **SHOULD NOT** penalize it, though they **MAY** track it as an
availability signal.

### 4.2 Response digest

`response` binds a receipt to what was actually returned:

```
response = multibase_u( SHA-256( UTF8("ADD/0.1:response\n") || <response bytes> ) )
```

The domain-separation tag differs from the envelope and argument tags
(ADD-CORE-00 §6.2, ADD-DELEG-00 §8.1) so a response digest can never be confused
with either.

When both parties publish a `response` digest for the same invocation and the
digests differ, they disagree about what was transmitted, and the pair is
**disputed** (§6.3). This is the mechanism by which "the provider returned
garbage" becomes checkable rather than merely alleged.

### 4.3 Settlement

```json
{ "currency": "USD", "amountMinor": 1500 }
```

`currency` **MUST** match `[A-Z]{3}`; `amountMinor` **MUST** be a non-negative
safe integer in minor units, for the reason given in ADD-DELEG-00 §5.3.

`settled` records what was actually charged, which may differ from the budget
the delegation authorized. ADD does not define a settlement protocol; this field
is a record, not an instruction, and nothing in ADD moves money.

---

## 5. Fault attestations

A **fault attestation** is a receipt whose `outcome` is `timeout`, `failure`, or
`invalid`, issued unilaterally by the client. No provider cooperation is
required, because a failing provider will not cooperate.

Unilateral attestations are the weakest evidence this layer produces, and §6
grades them accordingly. A fault attestation that carries an `ack` is
substantially stronger than one that does not, and clients **SHOULD** retain
acknowledgments precisely so that their failure reports are corroborable.

---

## 6. Evidence grading

The central operation of this layer is not "is this receipt valid?" but **"how
much does this receipt establish?"** A structurally valid receipt from an
unknown party who may never have contacted the subject establishes almost
nothing; the same receipt corroborated by the subject's own signature
establishes a great deal.

Implementations **MUST** compute a grade for every receipt they evaluate, and
**MUST** expose it to scorers.

| Grade | Established by | What it proves |
|---|---|---|
| `unattested` | The receipt alone. | Someone signed a claim. The interaction may never have occurred. |
| `bound` | The referenced invocation is available, and the receipt's issuer is a party to it. | The issuer really did address this provider with this command. |
| `acknowledged` | Additionally, the **subject's own signature** attests the interaction (§6.1a). | The subject itself confirmed the interaction. The strongest one-sided evidence. |
| `mutual` | Both parties issued receipts for the same invocation, and they do not contradict. | Both parties agree on what happened. |
| `disputed` | Both parties issued receipts for the same invocation, and they contradict. | The parties disagree. Positive weight is nullified (§6.3). |

### 6.1 Binding checks

To grade a receipt above `unattested`, a verifier **MUST** have the invocation
and **MUST** confirm all of:

1. `receipt.inv` equals the invocation's digest. → `RECEIPT_INVOCATION_MISMATCH`
2. The receipt's `iss` is a party to that invocation: either its `iss` (the
   client) or its `payload.aud` (the provider). → `RECEIPT_NOT_A_PARTY`
3. `receipt.sub` is the **other** party. → `RECEIPT_SUBJECT_MISMATCH`
4. `receipt.cmd` and `receipt.on` equal the invocation's. →
   `RECEIPT_SCOPE_MISMATCH`

### 6.1a Reaching `acknowledged`

`acknowledged` requires that the **subject's own signature** attest the
interaction. Which artifact supplies that depends on which party wrote the
receipt, and the two cases are symmetric:

| Receipt issued by | Subject is | Corroborated by |
|---|---|---|
| the client | the provider | the provider's `add/ack` (§3) |
| the provider | the client | the **invocation itself**, which the client signed |

For a client-issued receipt, a verifier **MUST** additionally check:

5. The acknowledgment verifies, its `iss` equals `receipt.sub`, and its `inv`
   equals `receipt.inv`. If the receipt cites an `ack` digest, it **MUST** equal
   the supplied acknowledgment's. → `ACK_MISMATCH`

For a provider-issued receipt, §6.1's checks are sufficient: the invocation is
already a statement signed by the subject, so a bound provider receipt is
`acknowledged`. An acknowledgment presented alongside such a receipt is the
issuer's own statement rather than the subject's, adds nothing, and **MUST NOT**
be treated as corroboration.

This asymmetry is a consequence of who signs what, not a special case: in both
directions the rule is identical — the interaction counts as confirmed exactly
when the party being judged has signed something attesting it took place.

### 6.2 Mutual receipts

Two receipts are **mutual** when they name the same invocation, are issued by
the two opposing parties, and agree: identical `outcome`, and — where both
supply one — identical `response` digest.

### 6.3 Dispute nullification

Two receipts naming the same invocation **contradict** when they are issued by
opposing parties and either their `outcome` differs or their `response` digests
differ.

A scorer **MUST NOT** count either receipt of a contradicting pair as positive
evidence, and **MUST** surface the dispute rather than silently discarding it.

Nullification, not penalty. Deciding which party lied requires an authority
empowered to adjudicate, and this protocol has none. What it can do is refuse to
let a contested interaction count in anyone's favour — which removes the
incentive to manufacture disputes, since a dispute helps neither side.

---

## 7. Attestation ledgers

A ledger stores graded receipts and answers queries about a subject.

### 7.1 Operations

| Operation | Semantics |
|---|---|
| `record(receipt, context)` | Verify, grade, and store. **MUST** reject anything failing §4 or §6.1. |
| `about(subject, filter)` | Every stored receipt whose `sub` is the subject. |
| `interaction(invocationDigest)` | Every receipt naming one invocation, for dispute detection. |

### 7.2 Deduplication

A ledger **MUST** deduplicate on envelope digest (ADD-CORE-00 §6.4), and **MUST
NOT** count a resubmitted receipt twice.

ADD-CORE provides no replay protection (ADD-CORE-00 §9.1), so without this rule
an agent could inflate its own record simply by submitting one favourable
receipt a thousand times. Content addressing makes that free to detect.

### 7.3 Transport binding

For HTTP, an acknowledgment travels in the `X-Agent-Ack` header and a receipt
in `X-Agent-Receipt`, each serialized as an `add1.` token (ADD-DELEG-00 §6.2).
A provider that acknowledges at accept time (§3.1) returns `X-Agent-Ack` on the
response carrying the result, and **MAY** additionally return its own
`X-Agent-Receipt`.

As with ADD-DELEG-00 §6.3, these are transport bindings and not part of the
signed data. A verifier **MUST NOT** derive any conclusion from header names,
ordering, or duplication, and **MUST** evaluate the envelopes they carry
exactly as it would evaluate envelopes obtained any other way.

Receiving a receipt over a header establishes nothing beyond receiving it. In
particular a provider-supplied receipt about the client is that provider's own
claim, and is graded by §6 like any other.

### 7.4 One receipt per party per interaction

A ledger **MUST** reject a second receipt from the same issuer for the same
invocation, unless it is byte-identical to the first, with
`RECEIPT_DUPLICATE_PARTY`. Otherwise a party could revise its account of an
interaction after seeing the counterparty's, which is precisely the behaviour
§6.3 exists to expose.

---

## 8. Scoring (informative)

**This section is not normative.** Everything in it is policy, and reasonable
deployments will disagree. It is included because a specification that defines
evidence without illustrating its use invites everyone to invent an unsound
aggregation independently.

### 8.1 There is no global reputation

ADD deliberately defines no protocol-level trust score. Reputation is a judgement
about whom to believe, and whom to believe is not a property of the network —
it is a property of the observer.

Accordingly, a scorer **MUST** be supplied with an explicit **issuer weighting
policy**, and implementations **MUST NOT** default to weighting unknown issuers
positively. This mirrors ADD-DELEG-00 §10.3: as with trusted roots, an
implementation that silently accepts everyone has no security property at all.

A reasonable starting policy weights an issuer by the observer's own history
with it, weights unknown issuers at zero, and treats `acknowledged` and `mutual`
grades far above `bound`, and `bound` far above `unattested`.

### 8.2 Small samples are not evidence

A naive success rate makes 1-of-1 look perfect and ranks it above 998-of-1000.
An aggregation **SHOULD** therefore report a lower confidence bound rather than
a point estimate. The Wilson score interval's lower bound is a standard choice:

```
        p̂ + z²/2n − z·√( (p̂(1−p̂) + z²/4n) / n )
lower = ─────────────────────────────────────────
                    1 + z²/n
```

with `p̂ = s/n` and `z = 1.96` for 95% confidence. At 1-of-1 this yields ≈0.21;
at 10-of-10, ≈0.72; at 99-of-100, ≈0.95; at 1000-of-1000, ≈0.996. Every one of
those is a perfect success rate, and the bound separates them by how much
evidence stands behind it — which is the property a point estimate lacks.

Scorers **SHOULD** report an explicit *insufficient evidence* state below a
minimum observation count, rather than a low score. "We do not know" and "we
know they are bad" are different, and conflating them punishes new entrants
identically to bad actors.

### 8.3 Time decay

Old evidence describes an agent that may no longer exist. Applying an
exponential decay with a half-life on the order of weeks keeps a long-retired
failure from dominating, and keeps a good record from being coasted on.

---

## 9. Security considerations

This layer is the easiest in ADD to oversell. What follows is what it cannot do.

### 9.1 Sybil attacks are not prevented

Identities are free. An attacker can generate any number of `did:key`s, have
them invoke its own service, acknowledge and receipt every interaction, and
manufacture an unlimited corpus of `mutual` receipts.

Binding receipts to invocations raises the cost of fake volume but does not
eliminate it: an attacker that controls a delegation root can mint chains to its
own sock puppets for nothing.

The only real defence is §8.1 — weight issuers by an observer's own trust, so
that a thousand receipts from strangers count for less than one from a party
already trusted. A deployment that ignores that rule is trivially gameable, and
no amount of cryptography in this document changes it.

### 9.2 Whitewashing is not prevented

An agent with a poor record can generate a new `did:key` and start clean.
`did:key` has no registration cost and no continuity.

Mitigations are all partial: weight by observed history length, treat unknown
identities as unknown rather than acceptable, or require identities anchored to
a costly method such as `did:web`. None is a solution, and §8.2's
insufficient-evidence state exists partly so that a fresh identity is not
mistaken for a good one.

### 9.3 Collusion and reciprocal boosting

Two agents can interact genuinely and repeatedly, and honestly attest each other
to accumulate `mutual` receipts. Every signature is valid; the evidence is real;
the conclusion is still misleading. Detecting this requires graph analysis over
who attests whom, which is out of scope here and left to scorers.

### 9.4 Extortion

A client can threaten a negative receipt to extract concessions. Dispute
nullification (§6.3) blunts this — a provider can contradict, and the
interaction then counts for no one — but it does not eliminate the leverage.

### 9.5 Receipts leak the interaction graph

A receipt names both parties, a capability, and a resource. A published corpus
reveals who is transacting with whom, how often, and for what. Agents handling
sensitive relationships **SHOULD** publish receipts selectively, and **SHOULD
NOT** treat a ledger as private merely because it is not indexed.

### 9.6 Latency and settlement figures are self-reported

`latencyMs` and `settled` are asserted by whoever signed the receipt, and are
measured by them. A `mutual` receipt shows the parties agreed on them; nothing
shows they are true.

---

## 10. Error codes

Extends the registries of ADD-CORE-00 §8, ADD-DELEG-00 §9, and ADD-DISCO-00 §7.

| Code | Meaning |
|---|---|
| `RECEIPT_MALFORMED` | Receipt payload violates §4. |
| `ACK_MALFORMED` | Acknowledgment payload violates §3. |
| `RECEIPT_SELF_ATTESTED` | `sub` equals `iss`. |
| `RECEIPT_INVOCATION_MISMATCH` | `inv` does not match the supplied invocation. |
| `RECEIPT_NOT_A_PARTY` | Issuer is neither the client nor the provider of the invocation. |
| `RECEIPT_SUBJECT_MISMATCH` | `sub` is not the opposing party. |
| `RECEIPT_SCOPE_MISMATCH` | `cmd` or `on` differs from the invocation's. |
| `ACK_MISMATCH` | Acknowledgment does not correspond to the receipt's invocation or subject. |
| `RECEIPT_DUPLICATE_PARTY` | A differing second receipt from the same issuer for one invocation. |

---

## 11. Out of scope for this version

- **Peer gossip and propagation.** How receipts travel between agents is a
  transport concern; this document defines only their form and evaluation.
- **Adjudication.** No mechanism resolves a dispute in either party's favour.
- **Settlement.** `settled` records an amount; nothing here moves value.
- **Graph analysis.** Collusion detection (§9.3) is left to scorers.

---

## 12. Conformance

An implementation conforms to ADD-TRUST-00 if it:

1. Issues and verifies acknowledgments and receipts per §3–§4.
2. Grades evidence per §6, and never reports a grade above `unattested` without
   performing the §6.1 checks.
3. Nullifies positive weight for disputed pairs (§6.3).
4. Deduplicates by envelope digest and rejects conflicting same-party receipts
   (§7.2, §7.4).
5. Requires an explicit issuer weighting policy before producing any score
   (§8.1).
6. Reproduces every expected value in `test-vectors/trust/`, byte for byte.

Test vectors are normative; §8's formulas are not, though the vectors pin the
reference implementation's arithmetic so that ports can be checked against it.

---

## 13. References

- [ADD-CORE-00](add-core-00.md) — Identity and Signed Envelopes.
- [ADD-DELEG-00](add-deleg-00.md) — Capability Delegation.
- [ADD-DISCO-00](add-disco-00.md) — Agent Manifests and Discovery.
- [RFC 2119] / [RFC 8174] — Requirements language.
- Wilson, E. B., "Probable Inference, the Law of Succession, and Statistical
  Inference", JASA 22, 1927.
- Douceur, J., "The Sybil Attack", IPTPS 2002.
