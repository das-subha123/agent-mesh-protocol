# ADD-DISCO-00: Agent Manifests and Exact-Match Discovery

**Protocol:** ADD (Agent Discovery, Delegation & Trust)
**Layer:** 1 — Discovery (Phase A: manifests and exact-match resolution)
**Version:** 0.1
**Status:** Draft
**Depends on:** [ADD-CORE-00](add-core-00.md), [ADD-DELEG-00](add-deleg-00.md)

---

## 1. Introduction

An agent that wants a service performed must answer three questions before it
can act: *who offers this*, *how do I reach them*, and *what authority will they
demand*. This document specifies the artifact that answers all three — the
**agent manifest** — and the two lookups that retrieve it without any
infrastructure beyond DNS and HTTPS.

```
                    ┌────────────────────────────┐
  intent ──────────▶│  ADD-DISCO-VECTOR (later)  │  semantic ranking
                    └─────────────┬──────────────┘
                                  │ ranks
                    ┌─────────────▼──────────────┐
  domain / DID ────▶│      ADD-DISCO (here)      │  signed manifests
                    └─────────────┬──────────────┘
                                  │ declares abilities and delegation roots
                    ┌─────────────▼──────────────┐
                    │        ADD-DELEG           │  capability chains
                    └────────────────────────────┘
```

### 1.1 Scope

This document specifies **exact-match** discovery: given a domain or a DID,
obtain a verified manifest; given an ability and a resource, find the manifests
that declare them. Semantic and vector-based ranking is deliberately excluded
and is specified separately.

The split is not merely editorial. Semantic ranking requires an embedding model
and an index; a developer must be able to publish `agent.json` and resolve it
from a laptop with no such dependency. Ranking is a *quality* improvement over a
candidate set. This document defines the candidate set.

### 1.2 Requirements language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in [RFC 2119] and [RFC 8174] when, and only when, they
appear in all capitals.

### 1.3 Terminology

- **Manifest** — a signed statement describing an agent's identity, endpoints,
  and offered capabilities.
- **Subject** — the agent the manifest describes, named by a DID.
- **Origin** — where a manifest was retrieved from, and by what means.
- **Registry** — an index of manifests supporting exact-match lookup.

---

## 2. The manifest

A manifest is an ADD-CORE envelope with `typ` set to `add/manifest`. Reusing
the envelope means manifests need no new signature-checking code path, and a
manifest, a delegation, and a receipt all verify identically.

### 2.1 Payload

| Field | Type | Required | Description |
|---|---|---|---|
| `subject` | string | **yes** | DID of the agent this manifest describes. |
| `name` | string | **yes** | Short human-readable name. 1–128 characters. |
| `description` | string | no | Human-readable summary. Up to 1024 characters. |
| `domains` | array of string | no | Domain names the agent claims (§4). |
| `endpoints` | array of object | **yes** | Reachable network endpoints (§2.3). **MUST** be non-empty. |
| `capabilities` | array of object | **yes** | Offered capabilities (§2.4). **MUST** be non-empty. |
| `delegation` | object | no | Authority the agent requires from callers (§2.5). |
| `exp` | number | **yes** | Expiry, integer seconds since the Unix epoch. |
| `nbf` | number | no | Not-valid-before. Defaults to the envelope's `iat`. |
| `meta` | object | no | Non-normative annotations. **MUST NOT** affect any decision. |

A verifier **MUST** reject a manifest payload carrying any other member, with
`MANIFEST_MALFORMED`. This matches ADD-CORE-00 §5.3 and ADD-DELEG-00 §2: an
unrecognized field is one the verifier cannot act on, and silently ignoring it
would misrepresent an agent whose author believed it had been published.

### 2.2 Self-issued only

`subject` **MUST** equal the envelope's `iss`. A manifest is an agent's
statement about itself, and nothing else at this version.

Third-party attestations — a registry vouching for an agent, or a marketplace
asserting an SLA — are explicitly **out of scope**. They are reputation claims,
they belong to `ADD-ATTEST`, and conflating them with self-description here
would let a manifest's signature imply endorsement it does not carry.

### 2.3 Endpoints

```json
{
  "id": "a2a-main",
  "protocol": "a2a",
  "url": "https://api.example.com/a2a",
  "transport": "streamable-http"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | **yes** | Unique within the manifest. `[A-Za-z0-9._-]{1,64}`. |
| `protocol` | string | **yes** | `a2a`, `mcp`, or `http`. |
| `url` | string | **yes** | Absolute `https:` URL (§2.6). |
| `transport` | string | no | Protocol-specific transport hint, e.g. `streamable-http`, `sse`. |

Endpoint `id` values **MUST** be unique within a manifest, or
`MANIFEST_DUPLICATE_ID`. ADD does not define the wire protocol at these
endpoints — that is A2A's and MCP's job. ADD only says where they are and what
authority they will demand.

### 2.4 Capabilities

A capability binds an **ADD-DELEG ability** to an endpoint. This binding is the
point of the whole layer: what discovery returns is directly what delegation
consumes.

```json
{
  "ability": "invoice/read",
  "on": "https://api.example.com/invoices/*",
  "endpoint": "a2a-main",
  "tool": "read_invoice",
  "description": "Fetch a single invoice as structured JSON.",
  "input": { "type": "object", "properties": { "invoiceId": { "type": "string" } } },
  "output": { "type": "object" },
  "pricing": { "currency": "USD", "amountMinor": 2, "unit": "call" }
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `ability` | string | **yes** | Ability offered. **MUST** satisfy ADD-DELEG-00 §3. |
| `on` | string | **yes** | Resource pattern served. **MUST** satisfy ADD-DELEG-00 §4. |
| `endpoint` | string | **yes** | `id` of an endpoint declared in this manifest. |
| `tool` | string | no | For `mcp` endpoints, the tool name to call. |
| `description` | string | no | Human-readable summary. Up to 1024 characters. |
| `input` | object | no | JSON Schema for arguments. |
| `output` | object | no | JSON Schema for results. |
| `pricing` | object | no | Indicative price (§2.7). |

A capability's `endpoint` **MUST** name an endpoint declared in the same
manifest, or `MANIFEST_ENDPOINT_UNKNOWN`.

Because `ability` and `on` use ADD-DELEG's grammar, a client can take a
capability straight from a manifest and mint a delegation for it with no
translation — and a wildcard in a manifest (`invoice/*`) means the same thing it
means in a grant.

### 2.5 Declared delegation requirements

```json
{
  "required": true,
  "roots": ["did:key:z6MkOwner..."],
  "invocationRequired": true
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `required` | boolean | no | Whether a delegation chain is required to invoke. Defaults to `false`. |
| `roots` | array of string | no | DIDs the agent accepts as chain roots (ADD-DELEG-00 §7 step 4). |
| `invocationRequired` | boolean | no | Whether a signed invocation (ADD-DELEG-00 §8) is required. Defaults to `false`. |

This block tells a caller what to bring *before* it makes a request, turning an
inevitable rejection into a pre-flight check.

It is **advisory to the caller and binding on no one**. A verifier **MUST NOT**
infer from `"required": false` that a request will be honored, and a service
**MUST** enforce its actual policy at invocation time regardless of what its
manifest says. A manifest is a published intention; the enforcement point is the
service.

### 2.6 URL constraints

Every `url` **MUST** be an absolute URL with scheme `https:`. Implementations
**MUST** reject `http:`, and **MUST** reject URLs carrying a fragment.

Plaintext is refused because §4's domain binding derives entirely from TLS. An
`http:` endpoint in a manifest would offer no assurance that the party answering
is the party the manifest names, while looking as though it did.

### 2.7 Pricing

```json
{ "currency": "USD", "amountMinor": 2, "unit": "call" }
```

`currency` **MUST** match `[A-Z]{3}`; `amountMinor` **MUST** be a non-negative
safe integer in the currency's minor units, for the same reason as
ADD-DELEG-00 §5.3; `unit` **MUST** be one of `call`, `token`, `second`, or
`byte`.

Pricing is **indicative only**. It is a published intention, subject to change
the moment the manifest is re-signed, and it is not a quotation and not a
contract. Binding prices require a settlement protocol, which ADD does not
define at this version.

### 2.8 Expiry

`exp` is **REQUIRED**. `did:key` has no revocation (ADD-CORE-00 §9.3), so an
immortal manifest would advertise an agent's endpoints and prices forever, with
no way to withdraw them. Publishers **SHOULD** choose a lifetime matching their
re-publication cadence — hours to days, not years — and **SHOULD** re-sign on a
schedule shorter than `exp`.

---

## 3. Resolution

Two mechanisms retrieve a manifest. Both are exact-match: they answer "what does
*this* domain publish", never "who can do *this* thing".

### 3.1 Well-known URI

The manifest for a domain is published at:

```
https://<domain>/.well-known/agent.json
```

Retrieval **MUST** use HTTPS with certificate validation. A client **MUST**
follow no more than 3 redirects, and **MUST** treat a cross-origin redirect as
changing the origin for the purposes of §4 — a manifest fetched from
`b.example` after a redirect from `a.example` is a manifest from `b.example`.

Clients **SHOULD** enforce a response size limit before parsing. 256 KiB is a
reasonable default.

The response body is the signed manifest envelope as JSON, served with
`Content-Type: application/json`.

### 3.2 DNS TXT record

A domain **MAY** announce its agent without serving a file, using a TXT record
at the `_add` subdomain:

```
_add.example.com. IN TXT "v=ADD1; did=did:key:z6Mk...; manifest=https://agents.example.com/a.json"
```

The record is a `;`-separated list of `key=value` pairs, following the
convention of SPF and DKIM.

| Key | Required | Meaning |
|---|---|---|
| `v` | **yes** | Version tag. **MUST** be `ADD1`. |
| `did` | **yes** | DID of the agent serving this domain. |
| `manifest` | no | Absolute `https:` URL of the manifest. Defaults to the §3.1 well-known URI. |

Parsers **MUST** ignore unrecognized keys, so that future versions can add
fields without breaking deployed resolvers. This differs from the fail-closed
rule applied elsewhere in ADD, and the difference is deliberate: a TXT record
carries no authority. It is a *pointer*, and every security decision is made
after fetching and verifying the manifest it points to. Unknown keys here can
grant nothing.

A record whose `v` is absent or not `ADD1`, or which lacks `did`, **MUST** be
rejected with `DNS_RECORD_MALFORMED`.

When a TXT record names a `did`, a client **MUST** check that the resolved
manifest's `subject` equals it, and **MUST** reject a mismatch with
`MANIFEST_SUBJECT_MISMATCH`. Otherwise a domain could point at a manifest it
does not control.

---

## 4. Domain binding

This is the load-bearing security section of this document.

A manifest may list `domains` it claims. **A signature proves nothing about
domain control.** Anyone can generate a `did:key` and sign a manifest asserting
`"domains": ["google.com"]`; the signature will verify perfectly, because it
only attests that the key's holder wrote those bytes.

Domain control is established by **where the manifest came from**, not by what
it says:

| Fact | Established by |
|---|---|
| This DID authored this manifest | The envelope signature (ADD-CORE-00 §7) |
| This domain published this manifest | HTTPS retrieval from that domain (§3.1), with a valid certificate |

Only the **conjunction** binds a DID to a domain. Neither half suffices:

- A verified signature on a manifest obtained from a mirror, a cache, a registry,
  or a peer proves authorship and **nothing about any domain in it**.
- An HTTPS fetch of an unsigned or invalid document proves the domain served
  bytes, and nothing about which agent they describe.

Accordingly:

1. A verifier **MUST NOT** treat any entry in `domains` as verified unless the
   manifest was retrieved over HTTPS from that exact domain, via §3.1, or via a
   §3.2 record published under that domain.
2. A verifier presented with a manifest of unknown origin **MUST** treat every
   `domains` entry as an unverified claim, and **SHOULD** surface it to callers
   as such rather than discarding it silently.
3. Implementations **MUST** make the origin an explicit input to manifest
   verification. An API that verifies a manifest without being told where it
   came from cannot implement rule 1, and will produce a "valid" result that
   callers will reasonably misread as domain-verified.

Domain matching is case-insensitive on the ASCII range after normalizing to
lowercase, and **MUST** be compared label by label. A manifest claiming
`example.com` is **not** verified by retrieval from `evil-example.com` or
`example.com.attacker.net`.

### 4.1 Relationship to `did:web`

`did:web:example.com` encodes domain control into the identifier itself, which
would collapse this two-part check into one. ADD-CORE-00 supports only
`did:key`, because `did:web` requires a network resolver and would forfeit
offline verifiability. A future version may allow `did:web` subjects, at which
point §4's conjunction becomes automatic for those subjects. Until then, the
origin check is mandatory.

---

## 5. Verification

A verifier presented with a candidate manifest **MUST** perform these steps in
order, aborting at the first failure:

1. **Envelope.** Verify per ADD-CORE-00 §7, expecting type `add/manifest`.
   → core error codes
2. **Payload.** Validate against §2. → `MANIFEST_MALFORMED`
3. **Subject.** `payload.subject` equals the envelope's `iss`. →
   `MANIFEST_SUBJECT_MISMATCH`
4. **Endpoint references.** Every capability's `endpoint` names a declared
   endpoint. → `MANIFEST_ENDPOINT_UNKNOWN`
5. **Identifier uniqueness.** Endpoint `id` values are unique. →
   `MANIFEST_DUPLICATE_ID`
6. **Validity window.** `nbf` (defaulting to `iat`) has arrived and `exp` has
   not passed, within the clock skew tolerance. →
   `MANIFEST_NOT_YET_VALID`, `MANIFEST_EXPIRED`
7. **Origin.** If the caller supplied an origin, partition `domains` into
   verified and unverified per §4. If the caller demanded a specific domain be
   verified and it is not → `MANIFEST_DOMAIN_UNVERIFIED`.

On success the verifier obtains a **resolved manifest**: the subject, the
endpoints, the capabilities, the declared delegation requirements, the validity
window, and the partition of claimed domains into verified and unverified.

### 5.1 A verified manifest is an advertisement

Verification establishes that an agent published this description of itself and
that it has not expired. It establishes nothing about whether the agent is
competent, honest, solvent, or reachable, and nothing about whether it will
honor the prices or capabilities it lists.

Nothing in this layer is evidence of good behavior. That is `ADD-ATTEST`'s
purpose, and until it exists, a caller's protection is `ADD-DELEG` — bound
authority and a budget, so that a dishonest agent's upside is capped before it
is ever contacted.

---

## 6. Registries

A registry is an index over verified manifests supporting exact-match lookup.

### 6.1 Operations

| Operation | Semantics |
|---|---|
| `publish(manifest, origin)` | Verify per §5, then index. **MUST** reject anything that fails verification. |
| `get(did)` | The current manifest for a subject, or nothing. |
| `find(query)` | Every manifest offering a matching capability. |

A `find` query names an `ability` and **MAY** name a `resource`. A manifest
matches when it declares a capability whose `ability` **permits** the queried
ability and whose `on` **permits** the queried resource, using ADD-DELEG-00
§3.1 and §4.1 unchanged.

Reusing the delegation matcher is deliberate: a registry that matched more
loosely than the delegation layer would return agents that cannot be delegated
to, and one that matched more strictly would hide agents that can.

### 6.2 Expiry and replacement

A registry **MUST NOT** return an expired manifest, and **MUST** replace a
subject's entry when it indexes a newer manifest for the same subject. "Newer"
means a strictly greater envelope `iat`; a registry **MUST** ignore a manifest
whose `iat` is less than or equal to the one it already holds for that subject,
which prevents a captured older manifest from being replayed to reinstate
retired endpoints.

### 6.3 Registries are not authorities

A registry that hands a client a manifest conveys only what it received. A
client **MUST** re-verify a manifest it obtained from a registry, and **MUST
NOT** treat registry inclusion as domain verification (§4) or as endorsement.

---

## 7. Error codes

Extends the ADD-CORE-00 §8 and ADD-DELEG-00 §9 registries.

| Code | Meaning |
|---|---|
| `MANIFEST_MALFORMED` | Payload violates §2. |
| `MANIFEST_EXPIRED` | `exp` has passed. |
| `MANIFEST_NOT_YET_VALID` | `nbf` has not arrived. |
| `MANIFEST_SUBJECT_MISMATCH` | `subject` does not match `iss`, or a DNS record's `did`. |
| `MANIFEST_ENDPOINT_UNKNOWN` | A capability names an undeclared endpoint. |
| `MANIFEST_DUPLICATE_ID` | Endpoint identifiers collide. |
| `MANIFEST_DOMAIN_UNVERIFIED` | A required domain claim is not established by origin. |
| `DNS_RECORD_MALFORMED` | TXT record is not a valid `ADD1` record. |
| `REGISTRY_NOT_FOUND` | No manifest for the requested subject. |

---

## 8. Security considerations

### 8.1 Manifests are self-asserted

Everything in a manifest except the signature is a claim by its subject.
Capabilities, prices, and descriptions are marketing copy signed by its author.
Treat a manifest as a starting point for a bounded interaction, never as
evidence.

### 8.2 Discovery widens the attack surface by design

The purpose of this layer is to let agents contact parties no human vetted. A
malicious manifest is cheap to publish and costs an attacker one keypair.
Clients **SHOULD** require a delegation with a budget (ADD-DELEG-00 §5.3) before
invoking a newly discovered agent, so the loss from a hostile discovery is
bounded by construction rather than by judgment.

### 8.3 Manifest fetching is server-side request forgery

Resolving a manifest means fetching an attacker-influenced URL, and following
`endpoints[].url` means doing it again. Implementations **SHOULD** refuse URLs
resolving to loopback, link-local, or private address ranges, **SHOULD** bound
redirects and response size (§3.1), and **SHOULD** apply timeouts. A discovery
client inside a private network is an SSRF vector pointed at its own
infrastructure.

### 8.4 Enumeration

Publishing a manifest publishes an agent's capabilities, endpoints, and prices
to anyone who asks. Operators **SHOULD** treat `agent.json` as fully public and
**SHOULD NOT** describe internal-only capabilities in it.

### 8.5 Stale manifests

A manifest remains valid until `exp` even if the agent has retired the endpoints
it names. §6.2's monotonic `iat` rule prevents *replay* of a superseded
manifest, but not use of one that is merely old. Short lifetimes are the
mitigation.

---

## 9. Conformance

An implementation conforms to ADD-DISCO-00 if it:

1. Signs and verifies manifests per §2 and §5.
2. Reproduces every expected value in `test-vectors/disco/`, byte for byte.
3. Reports the error code named by each negative vector.
4. Never reports a domain as verified without a matching origin (§4).
5. Matches registry queries using the ADD-DELEG-00 predicates unchanged.

Test vectors are normative.

---

## 10. References

- [ADD-CORE-00](add-core-00.md) — Identity and Signed Envelopes.
- [ADD-DELEG-00](add-deleg-00.md) — Capability Delegation.
- [RFC 2119] / [RFC 8174] — Requirements language.
- [RFC 8615] — Well-Known Uniform Resource Identifiers.
- [RFC 1464] — Storing Arbitrary Attributes in DNS TXT Records.
- [A2A] — Agent2Agent Protocol.
- [MCP] — Model Context Protocol.
