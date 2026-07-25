# ADD-DELEG-00: Capability Delegation

**Protocol:** ADD (Agent Discovery, Delegation & Trust)
**Layer:** 2 — Capability Delegation
**Version:** 0.1
**Status:** Draft
**Depends on:** [ADD-CORE-00](add-core-00.md)

---

## 1. Introduction

Human authorization redirects a person to a consent screen. An autonomous agent
has no person to redirect and no screen to click. When Agent A wants Agent B to
do part of its work, today's options are to hand over an API key — granting B
everything A can do, forever — or to build a bespoke permission service.

ADD-DELEG defines the missing primitive: a **capability token** that lets an
agent grant a strict subset of its own authority to another agent, bounded in
time, scope, and budget, verifiable offline by the service that will honor it.

```
Owner ──grants──▶ Agent A ──attenuates──▶ Agent B ──attenuates──▶ Agent C
 "all invoices"    "read invoices"        "read invoice 42"       (cannot widen)
```

The central property is **attenuation**: every link in a delegation chain can
only narrow what it received. This is enforced by construction, not by policy —
§7 defines the checks, and no chain that widens authority can pass them.

### 1.1 Requirements language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in [RFC 2119] and [RFC 8174] when, and only when, they
appear in all capitals.

### 1.2 Terminology

- **Delegation** — one signed envelope granting authority from an issuer to an
  audience.
- **Chain** — an ordered sequence of delegations, root first, each issued by the
  audience of the one before it.
- **Root** — `chain[0]`, the delegation whose issuer is the authority the
  verifier already trusts.
- **Holder** — the audience of the final delegation; the agent entitled to
  exercise the capability.
- **Invocation** — a signed envelope in which the holder actually exercises the
  capability against a service (§8).
- **Verifier** — the service deciding whether to honor an invocation.

### 1.3 Why certificate chains rather than macaroons

Macaroons are the usual reference point for attenuable credentials, and this
specification borrows their **caveat** concept wholesale. It does not borrow
their mechanism.

A macaroon chains caveats with an HMAC, so the verifier must hold the same root
secret as the minter. That works inside one organization. It fails for the
agentic web, where the party issuing a delegation and the party honoring it are
routinely different companies — sharing a symmetric root secret with every
potential verifier means every verifier can mint tokens.

ADD delegations are therefore **public-key certificate chains**: each link is an
ADD-CORE envelope signed by its issuer, and a verifier needs no secret at all,
only the root's DID. This preserves ADD-CORE's offline-verifiability commitment
(§1.3 of ADD-CORE-00) across organizational boundaries.

---

## 2. The delegation envelope

A delegation is an ADD-CORE envelope with `typ` set to `add/delegation`. Its
payload is a JSON object with these members:

| Field | Type | Required | Description |
|---|---|---|---|
| `aud` | string | **yes** | DID of the agent receiving the authority. |
| `can` | array of string | **yes** | Abilities granted (§3). **MUST** be non-empty. |
| `on` | string | **yes** | Resource the abilities apply to (§4). |
| `exp` | number | **yes** | Expiry, integer seconds since the Unix epoch. |
| `nbf` | number | no | Not-valid-before. Defaults to the envelope's `iat`. |
| `nonce` | string | no | Multibase random value, ≥ 16 bytes, for replay caching. |
| `caveats` | array of object | no | Additional restrictions (§5). Defaults to `[]`. |
| `meta` | object | no | Non-normative annotations. **MUST NOT** affect authorization. |

A verifier **MUST** reject a delegation payload carrying any other member, with
`DELEGATION_MALFORMED`. The reasoning matches ADD-CORE-00 §5.3: an unrecognized
authorization field is one a verifier cannot enforce, and silently ignoring it
would honor a token whose author believed it was constrained.

`exp` is **REQUIRED**. There is no such thing as a non-expiring ADD delegation;
`did:key` has no revocation mechanism (ADD-CORE-00 §9.3), so a bounded lifetime
is the only thing standing between a key compromise and unbounded authority.
Issuers **SHOULD** use the shortest lifetime the task tolerates — minutes, not
days.

### 2.1 Example

```json
{
  "add": "0.1",
  "typ": "add/delegation",
  "iss": "did:key:z6MkOwner...",
  "iat": 1750000000,
  "payload": {
    "aud": "did:key:z6MkAgentA...",
    "can": ["invoice/read", "invoice/list"],
    "on": "https://api.example.com/invoices/*",
    "exp": 1750001200,
    "nonce": "uXy7d2K1p0QwErTyUiOp8A",
    "caveats": [
      { "type": "add/budget", "currency": "USD", "limitMinor": 500 }
    ]
  },
  "sig": "u..."
}
```

---

## 3. Abilities

An **ability** names an action. Abilities are strings in one of these forms:

| Form | Meaning |
|---|---|
| `namespace/action` | Exactly this action. |
| `namespace/*` | Every action in this namespace. |
| `*` | Every ability. Use sparingly. |

`namespace` and `action` **MUST** be non-empty and **MUST** match
`[A-Za-z0-9._-]+`. Any other string **MUST** be rejected with
`DELEGATION_MALFORMED`. Matching is **case-sensitive**, and a verifier **MUST
NOT** case-fold before comparing.

### 3.1 Ability matching

A granted ability `G` **permits** a requested ability `R` if and only if:

1. `G` is `*`; or
2. `G` equals `R` exactly; or
3. `G` is `ns/*` and `R` begins with `ns/`.

Nothing else permits. In particular `ns/read` does not permit `ns/read-all`, and
prefix matching is never applied to the action segment — only the explicit `/*`
form widens.

### 3.2 Ability set attenuation

An ability set `C` is an attenuation of ability set `P` if **every** member of
`C` is permitted by **at least one** member of `P`. If any member of `C` is not,
the chain **MUST** be rejected with `DELEGATION_ESCALATION`.

---

## 4. Resources

The `on` field names what the abilities apply to. It is an opaque string, by
convention a URI or a DID. Two forms are defined:

| Form | Meaning |
|---|---|
| `<exact>` | Exactly this resource. |
| `<prefix>/*` | Any resource beginning with `<prefix>/`. |
| `*` | Any resource. |

### 4.1 Resource matching

A granted resource `G` **permits** a requested resource `R` if and only if:

1. `G` is `*`; or
2. `G` equals `R` exactly; or
3. `G` ends with `/*` and `R` begins with `G` minus the trailing `*`.

Rule 3 retains the `/` in the compared prefix deliberately. A grant over
`https://api.example.com/docs/*` permits `https://api.example.com/docs/42` and
**MUST NOT** permit `https://api.example.com/docsecret`.

Verifiers **MUST** compare resource strings byte for byte after this rule.
Implementations **MUST NOT** normalize URIs — no percent-decoding, no case
folding of the host, no path collapsing. URI normalization is a well-known
source of authorization bypasses, and a verifier that normalizes differently
from the issuer will grant access the issuer did not intend. Callers that need
normalization **MUST** perform it before minting the delegation, so that the
issuer and the verifier compare the same bytes.

A chain link's `on` **MUST** be permitted by its parent's `on`, or the chain is
rejected with `DELEGATION_ESCALATION`.

---

## 5. Caveats

Caveats carry restrictions that do not fit the ability/resource/time model. Each
is a JSON object with a **REQUIRED** `type` string; remaining members are
defined per type.

### 5.1 Unknown caveats fail closed

A verifier that encounters a caveat `type` it does not implement **MUST** reject
the chain with `DELEGATION_CAVEAT_UNKNOWN`.

This rule is not negotiable and is the single most important sentence in this
document. A caveat is a *restriction*. Ignoring an unrecognized restriction
converts a narrow grant into a broad one — precisely inverting the issuer's
intent. Fail-closed means an issuer can add a new caveat type safely: old
verifiers refuse the token rather than over-honor it.

### 5.2 Caveats accumulate; they never loosen

The **effective caveat set** of a chain is the union of the caveats of every
link. A link does not need to repeat its parent's caveats — they apply
regardless.

Where the same caveat type (and, where applicable, the same discriminator such
as `currency`) appears more than once in a chain, the effective value is the
**most restrictive**: the minimum for a limit.

This makes caveat escalation structurally impossible. A child that states a
larger budget than its parent does not widen anything, because the minimum
across the chain still governs. There is consequently no
`DELEGATION_ESCALATION` check for caveats — the arithmetic already prevents it.

### 5.3 Core caveat registry

Caveat types in the `add/` namespace are reserved for ADD specifications. Third
parties **MUST** use a namespace they control (e.g. `com.example/my-caveat`).

#### `add/budget`

```json
{ "type": "add/budget", "currency": "USD", "limitMinor": 500 }
```

| Member | Type | Description |
|---|---|---|
| `currency` | string | ISO 4217 code. **MUST** match `[A-Z]{3}`. |
| `limitMinor` | number | Non-negative safe integer, in the currency's **minor units** (cents for USD). |

Monetary amounts are integers in minor units because binary floating point
cannot represent decimal currency exactly, and a signed authorization is the
last place a rounding discrepancy belongs.

Budgets constrain cumulative spend across every invocation under the chain.
They are **stateful**: see §5.4.

#### `add/max-invocations`

```json
{ "type": "add/max-invocations", "limit": 10 }
```

`limit` is a non-negative safe integer bounding how many invocations the chain
may authorize in total. Also stateful.

### 5.4 Stateful caveats require an accountant

`add/budget` and `add/max-invocations` bound *cumulative* consumption, which no
amount of signature checking can establish. A verifier honoring them **MUST**
consult a consumption ledger keyed by the chain's root delegation digest
(ADD-CORE-00 §6.4).

A verifier that encounters a stateful caveat and has no ledger available **MUST**
reject the chain with `DELEGATION_CAVEAT_FAILED`. Treating an unenforceable
budget as satisfied is the same error as ignoring an unknown caveat.

Ledger accounting **SHOULD** be atomic with respect to concurrent invocations.
A verifier that checks the balance and then debits it non-atomically permits
concurrent invocations to jointly exceed the limit.

---

## 6. Chains and serialization

### 6.1 Chain structure

A delegation chain is a JSON array of delegation envelopes, **root first**:

```
[ root, link₁, link₂, … ]
```

- The array **MUST** contain at least one delegation.
- Implementations **MUST** enforce a maximum chain length. The default is
  **8**, and implementations **MUST NOT** default above 16. Verification cost is
  linear in chain length and every link is attacker-supplied.
- For every `i > 0`, `chain[i].iss` **MUST** equal `chain[i-1].payload.aud`.
  Otherwise: `DELEGATION_CHAIN_BROKEN`.

### 6.2 Token serialization

For transport in an HTTP header, a chain is serialized as:

```
add1.<base64url( UTF8( JCS( chain ) ) )>
```

where `JCS` is RFC 8785 canonicalization (ADD-CORE-00 §6.1) and base64url is
unpadded (ADD-CORE-00 §4.2). The `add1.` prefix identifies the format and
version, and makes tokens greppable in logs.

The same serialization carries an invocation envelope (§8).

Decoders **MUST** reject input lacking the `add1.` prefix with
`DELEGATION_MALFORMED`, and **SHOULD** enforce a maximum token length before
decoding (ADD-CORE-00 §9.4). 8 KiB is a reasonable default.

### 6.3 Transport

A delegation token travels in the `X-Agent-Delegation` header. An invocation
token travels in `X-Agent-Invocation`.

These headers are transport bindings, not part of the signed data. A verifier
**MUST NOT** derive any authorization decision from header names, ordering, or
duplication.

---

## 7. Chain verification

Given a chain and a verification context, a verifier **MUST** perform these
steps in order and **MUST** abort at the first failure.

1. **Structure.** The value is a non-empty array no longer than the configured
   maximum. → `DELEGATION_MALFORMED`, `DELEGATION_CHAIN_TOO_LONG`
2. **Envelopes.** Every element verifies per ADD-CORE-00 §7 with expected type
   `add/delegation`. → core error codes
3. **Payloads.** Every payload satisfies §2, §3, §4, §5. →
   `DELEGATION_MALFORMED`
4. **Root trust.** `chain[0].iss` is a root the verifier trusts. →
   `DELEGATION_ROOT_UNTRUSTED`
5. **Linkage.** For every `i > 0`, `chain[i].iss == chain[i-1].payload.aud`. →
   `DELEGATION_CHAIN_BROKEN`
6. **Ability attenuation.** For every `i > 0`, `chain[i].payload.can` is an
   attenuation of `chain[i-1].payload.can` (§3.2). → `DELEGATION_ESCALATION`
7. **Resource attenuation.** For every `i > 0`, `chain[i-1].payload.on` permits
   `chain[i].payload.on` (§4.1). → `DELEGATION_ESCALATION`
8. **Validity window.** The effective window is the intersection across links:
   `nbf = max(nbfᵢ)`, `exp = min(expᵢ)`. Reject if
   `now + skew < nbf` → `DELEGATION_NOT_YET_VALID`, or
   `now - skew > exp` → `DELEGATION_EXPIRED`.
9. **Caveats.** Build the effective caveat set (§5.2). Reject unknown types
   (`DELEGATION_CAVEAT_UNKNOWN`); evaluate the rest
   (`DELEGATION_CAVEAT_FAILED`).
10. **Requested ability.** If the caller named an ability, the final link's
    `can` permits it. → `DELEGATION_ABILITY_DENIED`
11. **Requested resource.** If the caller named a resource, the final link's
    `on` permits it. → `DELEGATION_RESOURCE_DENIED`

Because each step already proved the chain narrows monotonically, the final
link's `can` and `on` are the effective grant — steps 10 and 11 need only
consult `chain[chain.length - 1]`.

On success the verifier obtains an **effective grant**: the root issuer
(`subject`), the final audience (`holder`), the effective abilities, resource,
window, caveat set, and the chain digest.

### 7.1 A verified chain is not an authorized request

A verified chain proves that a holder *may* do something. It does not prove that
the party who handed you the token *is* that holder — a chain on its own is a
**bearer credential**, and anyone who intercepts it can present it.

Deployments protecting anything of value **MUST** pair the chain with an
invocation (§8), which binds the request to the holder's key. Implementations
**SHOULD** make the bearer-only path require an explicit opt-in.

---

## 8. Invocations

An invocation is an ADD-CORE envelope with `typ` set to `add/invocation`,
signed by the holder, that exercises a capability against a specific service.

| Field | Type | Required | Description |
|---|---|---|---|
| `aud` | string | **yes** | DID of the service being invoked. |
| `cmd` | string | **yes** | The ability being exercised. **MUST** be a concrete `namespace/action`, never a wildcard. |
| `on` | string | **yes** | The concrete resource. **MUST NOT** contain a wildcard. |
| `prf` | string | **yes** | Digest (ADD-CORE-00 §6.4) of the final delegation in the chain being exercised. |
| `args` | string | no | Digest of the canonicalized request arguments (§8.1). |
| `nonce` | string | **yes** | Multibase random value, ≥ 16 bytes. |
| `exp` | number | **yes** | Expiry, integer seconds since the Unix epoch. |

Wildcards are forbidden in `cmd` and `on` because an invocation is an act, not a
grant. "I am exercising `invoice/*`" names no action a verifier could authorize.

### 8.1 Argument binding

`args` binds the invocation to the request body without inflating the token.
It is the ADD-CORE-00 §6.4 digest computed over the canonicalized arguments:

```
args = multibase_u( SHA-256( UTF8( "ADD/0.1:args\n" ) || UTF8( JCS( arguments ) ) ) )
```

The domain-separation tag differs from the envelope tag so an argument digest
can never collide with an envelope digest.

If `args` is present, the verifier **MUST** recompute the digest from the
arguments it actually received and **MUST** reject a mismatch with
`INVOCATION_ARGS_MISMATCH`. Without this, an attacker who intercepts a valid
invocation can substitute a different request body — the signature covers the
digest, so omitting the check makes the binding decorative.

Issuers **SHOULD** always include `args` when the request carries a body.

### 8.2 Invocation verification

In addition to chain verification (§7), a verifier **MUST**:

1. Verify the invocation envelope per ADD-CORE-00 §7, expecting type
   `add/invocation`. → core error codes
2. Check `payload.aud` equals the verifier's own DID. →
   `INVOCATION_AUDIENCE_MISMATCH`
3. Check `iss` equals the chain's holder — the final delegation's `aud`. This is
   the proof of possession. → `INVOCATION_HOLDER_MISMATCH`
4. Check `payload.prf` equals the digest of the final delegation. →
   `INVOCATION_PROOF_MISMATCH`
5. Check `cmd` and `on` are concrete, and run §7 steps 10–11 against them.
6. Check `exp` has not passed, allowing for skew. → `INVOCATION_EXPIRED`
7. Check `nonce` has not been seen for this holder within the invocation's
   lifetime. → `INVOCATION_REPLAYED`

Step 7 is **REQUIRED**, not advisory. ADD-CORE provides no replay protection
(ADD-CORE-00 §9.1); the nonce cache is where at-most-once semantics come from.
A verifier **MUST** retain each nonce at least until the invocation's `exp` plus
its clock skew tolerance, and **MUST** reject invocations whose `exp` is further
in the future than it is willing to retain state for.

---

## 9. Error codes

Extends the ADD-CORE-00 §8 registry.

| Code | Meaning |
|---|---|
| `DELEGATION_MALFORMED` | Payload, token, or chain structure violates this document. |
| `DELEGATION_EXPIRED` | Effective validity window has passed. |
| `DELEGATION_NOT_YET_VALID` | Effective validity window has not begun. |
| `DELEGATION_CHAIN_BROKEN` | A link's issuer is not its parent's audience. |
| `DELEGATION_CHAIN_TOO_LONG` | Chain exceeds the configured maximum length. |
| `DELEGATION_ESCALATION` | A link claims authority its parent did not hold. |
| `DELEGATION_ROOT_UNTRUSTED` | The chain root is not a trusted authority. |
| `DELEGATION_CAVEAT_UNKNOWN` | A caveat type the verifier cannot enforce. |
| `DELEGATION_CAVEAT_FAILED` | A caveat evaluated to false, or is unenforceable here. |
| `DELEGATION_ABILITY_DENIED` | The chain does not permit the requested ability. |
| `DELEGATION_RESOURCE_DENIED` | The chain does not permit the requested resource. |
| `INVOCATION_MALFORMED` | Invocation payload violates §8. |
| `INVOCATION_AUDIENCE_MISMATCH` | Invocation is addressed to a different service. |
| `INVOCATION_HOLDER_MISMATCH` | Invocation issuer is not the chain's holder. |
| `INVOCATION_PROOF_MISMATCH` | `prf` does not match the presented chain. |
| `INVOCATION_ARGS_MISMATCH` | `args` does not match the received arguments. |
| `INVOCATION_EXPIRED` | Invocation `exp` has passed. |
| `INVOCATION_REPLAYED` | Nonce has already been used. |

---

## 10. Security considerations

### 10.1 The confused deputy is the threat this layer exists to prevent

A service holding broad authority, acting on instructions from a less-privileged
caller, is the classic confused deputy. Delegation chains address it by making
authority travel *with* the request and narrow at every hop, so a sub-agent
literally cannot ask for more than it was given. This only holds if the verifier
checks the chain — a service that verifies the token and then acts with its own
ambient authority has reintroduced the bug.

### 10.2 There is no revocation

A delegation cannot be recalled before `exp`. If a holder's key is compromised,
every unexpired delegation to it is compromised. Short lifetimes are the
mitigation, and they are the only one this version provides. Deployments needing
true revocation must add a status service, which costs offline verifiability.

### 10.3 Root trust is the whole trust model

Every guarantee here reduces to "the verifier trusts `chain[0].iss`". An
implementation that defaults to trusting any root has no security at all.
Implementations **MUST** require the trusted root set to be supplied explicitly
and **MUST NOT** provide a default that accepts every root.

### 10.4 Time is asserted, not proven

`nbf` and `exp` are claims by their issuers (ADD-CORE-00 §9.2). A verifier with
a badly wrong clock will honor expired delegations. Verifiers **SHOULD**
synchronize time and **SHOULD NOT** configure large skew tolerances.

### 10.5 Chain length and payload size are attacker-controlled

Every link costs a signature verification, and every payload is canonicalized.
Enforce the length cap (§6.1) and a token size cap (§6.2) *before* doing
cryptographic work, or verification becomes an amplification vector.

### 10.6 Nonce cache sizing

The replay cache (§8.2) must hold every nonce until its invocation expires. An
attacker who can cause acceptance of long-lived invocations can therefore grow
that cache without bound. Verifiers **SHOULD** cap the accepted `exp` horizon —
sixty seconds is ample for an invocation — and evict on expiry.

---

## 11. Conformance

An implementation conforms to ADD-DELEG-00 if it:

1. Mints and verifies chains and invocations per §2–§8.
2. Reproduces every expected value in `test-vectors/deleg/`, byte for byte.
3. Reports the error code named by each negative vector.
4. Fails closed on unknown caveat types and on unenforceable stateful caveats.

Test vectors are normative.

---

## 12. References

- [ADD-CORE-00](add-core-00.md) — Identity and Signed Envelopes.
- [RFC 2119] / [RFC 8174] — Requirements language.
- [RFC 8785] — JSON Canonicalization Scheme.
- [RFC 4648] — Base encodings.
- Birgisson et al., "Macaroons: Cookies with Contextual Caveats", NDSS 2014.
- [UCAN] — User Controlled Authorization Networks.
