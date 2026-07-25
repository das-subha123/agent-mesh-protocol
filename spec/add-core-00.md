# ADD-CORE-00: Identity and Signed Envelopes

**Protocol:** ADD (Agent Discovery, Delegation & Trust)
**Layer:** Core (substrate for ADD-DELEG, ADD-DISCO, ADD-ATTEST)
**Version:** 0.1
**Status:** Draft
**Wire version string:** `0.1`

---

## 1. Introduction

ADD is an overlay protocol for the Agentic Web. It sits above agent messaging
and tool-context protocols — notably A2A (agent-to-agent messaging) and MCP
(agent-to-tool context) — and supplies three capabilities those protocols leave
undefined:

| Layer | Specification | Answers |
|---|---|---|
| 1. Discovery | `ADD-DISCO` | How does an agent *find* a service by intent? |
| 2. Delegation | `ADD-DELEG` | How does an agent *sub-authorize* another agent? |
| 3. Attestation | `ADD-ATTEST` | How does an agent *know* a peer is trustworthy? |

All three reduce to the same two operations: **name an agent**, and **sign a
structured statement it makes**. This document specifies those operations. It is
a dependency of all other ADD specifications and defines no network behavior of
its own.

### 1.1 Requirements language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this
document are to be interpreted as described in [RFC 2119] and [RFC 8174] when,
and only when, they appear in all capitals.

### 1.2 Terminology

- **Agent** — an autonomous software process that participates in ADD. An agent
  is identified by exactly one DID at a time.
- **Envelope** — the signed message container defined in §5.
- **Issuer** — the agent whose key signed an envelope, named by the `iss` field.
- **Verifier** — any party checking an envelope's validity.
- **Signing input** — the exact byte sequence a signature covers (§6).

### 1.3 Design constraints

The core is deliberately small, and three constraints explain most of its shape:

1. **Offline verifiability.** A verifier MUST be able to validate any core
   envelope with no network access. This is what allows the delegation layer to
   be useful between two agents in a single process, before any registry or
   network of peers exists.
2. **Cross-language reproducibility.** The signing input is defined over
   canonical JSON, not over a transport encoding, so that an implementation in
   any language can reproduce the signed bytes from a parsed object. Every
   normative rule in this document has a corresponding entry in
   `test-vectors/core/`.
3. **One verification routine.** Every ADD message type is the same envelope
   with a different `typ` and `payload`. Adding a message type MUST NOT require
   a new signature-checking code path.

---

## 2. Cryptographic algorithms

ADD 0.1 defines exactly one signature suite. Algorithm agility is intentionally
omitted at this version: a negotiable suite list is a downgrade-attack surface,
and a single mandatory algorithm keeps conformance testable.

| Purpose | Algorithm | Reference |
|---|---|---|
| Signature | Ed25519 (PureEdDSA, no pre-hash) | [RFC 8032] |
| Digest | SHA-256 | [FIPS 180-4] |

Implementations **MUST** support Ed25519 as specified in [RFC 8032] §5.1.
Implementations **MUST NOT** accept envelopes signed with any other algorithm at
this protocol version.

Verifiers **SHOULD** use an Ed25519 implementation that rejects non-canonical
signature encodings and small-order public keys (the [ZIP-215] validation
rules). Implementations that accept malleable signatures allow a third party to
produce a second distinct-but-valid signature over the same message, which
breaks any downstream logic that treats an envelope digest as unique.

### 2.1 Key sizes

| Item | Length |
|---|---|
| Ed25519 secret key (seed) | 32 bytes |
| Ed25519 public key | 32 bytes |
| Ed25519 signature | 64 bytes |

---

## 3. Identity

### 3.1 DID requirement

Every ADD agent **MUST** be identified by a W3C Decentralized Identifier [DID].
The `iss` field of every envelope **MUST** contain such an identifier.

### 3.2 The `did:key` method

Conformant implementations **MUST** support the `did:key` method [DID-KEY] for
Ed25519 keys. `did:key` embeds the public key in the identifier itself, so
resolution requires no network, no registry, and no trusted third party — this
is what satisfies the offline-verifiability constraint of §1.3.

Implementations **MAY** support additional DID methods (`did:web`, `did:plc`,
…). Such methods require a resolver and therefore network access; support for
them is specified outside the core and **MUST NOT** be required in order to
verify a core envelope.

### 3.3 Encoding a public key as `did:key`

Given a 32-byte Ed25519 public key `K`:

1. Prepend the Ed25519 multicodec prefix: the two bytes `0xED 0x01`. This is the
   unsigned-varint encoding of multicodec code `0xED` (`ed25519-pub`).
2. Encode the resulting 34 bytes with base58btc (§4.1).
3. Prepend the multibase prefix character `z`.
4. Prepend the string `did:key:`.

```
did:key:z<base58btc(0xED 0x01 || K)>
```

Because the 34-byte input always begins with `0xED 0x01`, every Ed25519
`did:key` produced by this procedure begins with the literal prefix `z6Mk`.
Implementations **MAY** use this as a cheap pre-validation check.

### 3.4 Decoding

Given a candidate identifier:

1. It **MUST** begin with `did:key:`. If it begins with `did:` but a different
   method, the verifier **MUST** report `DID_UNSUPPORTED_METHOD` (§8) rather
   than a generic parse failure, so callers can distinguish an unimplemented
   method from a malformed input.
2. Any fragment (`#…`), query (`?…`), or path (`/…`) suffix **MUST** be stripped
   before decoding. This allows verification-method URLs (§3.5) to be passed
   where a DID is expected.
3. The remaining identifier **MUST** begin with `z`; the rest **MUST** decode as
   base58btc.
4. The decoded bytes **MUST** begin with `0xED 0x01`. Any other multicodec
   prefix **MUST** be rejected with `DID_UNSUPPORTED_METHOD`.
5. The remainder **MUST** be exactly 32 bytes, and is the public key.

### 3.5 Verification method URL

The verification method identifier for a `did:key` is the DID followed by `#`
and the multibase key (that is, the DID's own identifier portion):

```
did:key:z6Mk...#z6Mk...
```

Core envelopes do not carry a key identifier, because a `did:key` names exactly
one key. Layers that support multi-key DID methods will need one; it is reserved
for those specifications.

---

## 4. Encodings

### 4.1 base58btc

base58btc uses the alphabet:

```
123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
```

Encoding treats the input as a big-endian integer and emits its base-58
representation, with the additional rule that **each leading zero byte of the
input is emitted as one leading `1` character**. Decoding is the inverse; a
decoder **MUST** reject any character outside the alphabet.

base58btc is required only because [DID-KEY] mandates it. ADD does not use it
elsewhere.

### 4.2 base64url

base64url is [RFC 4648] §5 (URL- and filename-safe alphabet) **without
padding**. Encoders **MUST NOT** emit `=` padding. Decoders **MUST** reject
input whose length modulo 4 is 1, and **MUST** reject any character outside the
alphabet.

base64url is used for binary values on the wire because ADD tokens travel in
HTTP header fields, where the base64url alphabet is safe and compact.

### 4.3 Multibase

Binary values in ADD messages are **self-describing** via a one-character
[MULTIBASE] prefix:

| Prefix | Encoding | Used for |
|---|---|---|
| `u` | base64url, unpadded | signatures, digests, and all other core binary values |
| `z` | base58btc | inside `did:key` identifiers only |

Implementations **MUST** produce `u` for core binary values, and **MUST** accept
both `u` and `z` when decoding. Any other prefix **MUST** be rejected with
`ENCODING_INVALID`.

---

## 5. The signed envelope

### 5.1 Structure

An ADD envelope is a JSON object with exactly six members:

```json
{
  "add": "0.1",
  "typ": "add/delegation",
  "iss": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
  "iat": 1750000000,
  "payload": { },
  "sig": "u5aRk..."
}
```

| Field | Type | Description |
|---|---|---|
| `add` | string | Protocol version. **MUST** be `"0.1"` for this specification. |
| `typ` | string | Payload type identifier (§5.2). **MUST** be non-empty. |
| `iss` | string | DID of the issuing agent. **MUST** be non-empty. |
| `iat` | number | Issuance time, integer seconds since the Unix epoch. **MUST** be a non-negative safe integer. |
| `payload` | any JSON value | Type-specific content. **MUST** be present. **MAY** be `null`. |
| `sig` | string | Multibase signature over the signing input (§6). |

All six fields are **REQUIRED** in a signed envelope.

### 5.2 The `typ` registry

`typ` values in the `add/` namespace are reserved for ADD specifications:

| `typ` | Defined by |
|---|---|
| `add/delegation` | `ADD-DELEG` |
| `add/manifest` | `ADD-DISCO` |
| `add/receipt` | `ADD-ATTEST` |

Third parties defining their own envelope types **MUST** use a namespace they
control (for example a reverse-DNS prefix, `com.example/my-type`) and **MUST
NOT** mint new `add/` types.

### 5.3 Unknown top-level fields are forbidden

A verifier **MUST** reject any envelope carrying a top-level field outside the
six defined in §5.1, with `ENVELOPE_MALFORMED`.

This rule is load-bearing rather than merely tidy. The signing input (§6)
enumerates the fields it covers, so an unrecognized top-level field would be
**unauthenticated data traveling inside an authenticated message**. A downstream
reader that plucked such a field out of a "verified" envelope would be reading
attacker-controlled input. Rejecting unknown fields closes that gap and costs
nothing, because extension data has a defined home: `payload`.

Extensions **MUST** therefore be carried inside `payload`, where they are
covered by the signature.

---

## 6. Signing input

### 6.1 Canonicalization

The signing input is computed over the [JCS] (RFC 8785) canonical serialization
of the envelope. JCS is used rather than a bespoke scheme so that implementers
in any language can reproduce the exact signed bytes from a parsed object,
without preserving the original text.

Two additional constraints apply beyond RFC 8785:

- Numbers **MUST** be finite. `NaN` and `±Infinity` have no JSON
  representation, and permissive serializers coerce them to `null` — which would
  let two semantically different payloads produce one signature. A
  canonicalizer **MUST** raise `CANONICALIZATION_FAILED` instead.
- Negative zero **MUST** be serialized as `0`, so a value has exactly one
  encoding.

Object members whose value is undefined/absent are omitted, matching JCS.

### 6.2 Domain separation

Let `E` be the envelope object **excluding** the `sig` member — that is, an
object with exactly the members `add`, `typ`, `iss`, `iat`, and `payload`.

The signing input is:

```
signing_input = UTF8("ADD/0.1:envelope\n") || UTF8(JCS(E))
```

where `||` denotes byte concatenation and the tag ends with a single line feed
(`0x0A`).

The domain-separation tag is **REQUIRED**. Without it, a signature minted by an
ADD agent could be replayed as a valid signature in any unrelated protocol that
happens to sign the same byte string with the same key — and agent identities
are long-lived keys likely to be reused across protocols. The tag binds every
ADD signature to this protocol and this version.

### 6.3 Signing procedure

To issue an envelope, given a signer holding the secret key for DID `D`:

1. Construct `E` with `add = "0.1"`, the chosen `typ`, `iss = D`, `iat` set to
   the current time in whole seconds, and the type-specific `payload`.
2. Compute `signing_input` per §6.2.
3. Compute `S = Ed25519-Sign(secret_key, signing_input)`.
4. Emit `E` with the additional member `sig = multibase_u(S)`.

### 6.4 Envelope digest

The **envelope digest** is a stable content identifier used by other layers to
reference an envelope (for example, an attestation receipt naming the delegation
token it was issued under):

```
digest = multibase_u(SHA-256(signing_input))
```

The digest is computed over the signing input rather than the full envelope, so
it is independent of the signature encoding and identical for all parties.

---

## 7. Verification

A verifier presented with a candidate envelope **MUST** perform the following
steps, and **MUST** abort at the first failure:

1. **Shape.** The value is a JSON object (not an array or scalar); it carries no
   top-level field outside §5.1; `add`, `typ`, `iss`, and `sig` are non-empty
   strings; `iat` is a non-negative safe integer; `payload` is present.
   → `ENVELOPE_MALFORMED`
2. **Version.** `add` equals `"0.1"`. → `ENVELOPE_VERSION_UNSUPPORTED`
3. **Type.** If the caller supplied an expected type, `typ` equals it.
   → `ENVELOPE_TYPE_MISMATCH`
4. **Issuer.** If the caller supplied an expected issuer, `iss` equals it.
   → `ISSUER_MISMATCH`
5. **Freshness.** `iat` **MUST NOT** exceed the verifier's current time plus its
   clock-skew tolerance. If the caller supplied a maximum age, `iat` **MUST NOT**
   be older than that. → `CLOCK_SKEW`
6. **Signature encoding.** `sig` decodes as multibase to exactly 64 bytes.
   → `SIGNATURE_INVALID`
7. **Key resolution.** `iss` resolves to a 32-byte Ed25519 public key (§3.4).
   → `DID_MALFORMED` / `DID_UNSUPPORTED_METHOD`
8. **Signature.** `Ed25519-Verify(public_key, signing_input, sig)` succeeds,
   where `signing_input` is recomputed per §6.2 from the received envelope.
   → `SIGNATURE_INVALID`

The default clock-skew tolerance is **60 seconds**. Implementations **SHOULD**
make it configurable and **SHOULD NOT** default it above 300 seconds.

### 7.1 Verification is not authorization

A successful verification establishes exactly one fact: *the holder of the
secret key for `iss` produced this `payload` at claimed time `iat`*.

It establishes nothing about whether the issuer is entitled to whatever the
payload requests. Authorization is the job of `ADD-DELEG`; reputation is the job
of `ADD-ATTEST`. Implementations **MUST NOT** treat a verified envelope as an
authorized one.

---

## 8. Error codes

Implementations **MUST** surface failures with these stable machine-readable
codes, so peers can react programmatically rather than by matching human-
readable strings.

| Code | Meaning |
|---|---|
| `ENCODING_INVALID` | Malformed base58btc, base64url, multibase, or UTF-8. |
| `CANONICALIZATION_FAILED` | Value cannot be canonicalized (non-finite number, circular reference, unsupported type). |
| `DID_UNSUPPORTED_METHOD` | Well-formed DID, but not a method/key type this implementation supports. |
| `DID_MALFORMED` | Not a syntactically valid DID. |
| `KEY_INVALID` | Key material of the wrong length or form. |
| `ENVELOPE_MALFORMED` | Envelope structure violates §5.1 or §5.3. |
| `ENVELOPE_VERSION_UNSUPPORTED` | `add` names a protocol version not implemented. |
| `ENVELOPE_TYPE_MISMATCH` | `typ` differs from the caller's expectation. |
| `SIGNATURE_INVALID` | Signature absent, malformed, or does not verify. |
| `ISSUER_MISMATCH` | `iss` differs from the caller's expectation. |
| `CLOCK_SKEW` | `iat` is too far in the future or too far in the past. |

---

## 9. Security considerations

### 9.1 The core provides no replay protection

An envelope is a standalone signed statement. Anyone who observes one can
present it again, to the same or a different verifier, and it will verify. The
`iat` field bounds how long a replay stays fresh, but freshness is not
uniqueness.

Layers that require at-most-once semantics **MUST** supply their own mechanism —
a nonce, a monotonic sequence number, or a verifier-side digest cache keyed on
§6.4. `ADD-DELEG` specifies this for delegation tokens.

### 9.2 Timestamps are claims, not facts

`iat` is asserted by the issuer and is only as trustworthy as the issuer.
Verifiers **MUST NOT** use `iat` to order events across mutually distrusting
agents, and **MUST NOT** rely on it for anything security-critical beyond
bounding replay windows.

### 9.3 Key compromise is unbounded without revocation

`did:key` has no revocation mechanism: the identifier *is* the key, so a
compromised key cannot be rotated without becoming a different agent. Deployments
handling material value **SHOULD** use short-lived delegated keys
(`ADD-DELEG`) rather than long-lived root identities, and **SHOULD** consider a
resolvable DID method that supports rotation for root identities.

### 9.4 Verification runs on hostile input

Every field reaching a verifier is attacker-controlled. Implementations
**SHOULD** enforce a maximum message size before parsing, **MUST NOT** let a
malformed signature or DID raise an unhandled exception on the verification
path, and **SHOULD** treat canonicalization of deeply nested payloads as a
resource-exhaustion risk (a depth or size bound is **RECOMMENDED**).

### 9.5 Comparison timing

Comparisons over secret-derived material **SHOULD** be constant-time with
respect to the compared contents. Ed25519 verification does not require this,
but layers that compare MACs or capability identifiers do.

---

## 10. Conformance

An implementation conforms to ADD-CORE-00 if it:

1. Produces and verifies envelopes per §5–§7.
2. Reproduces every expected value in `test-vectors/core/`, byte for byte.
3. Reports the error code named by each negative vector in
   `test-vectors/core/envelope-invalid.json`.

Test vectors are normative. Where this prose and a test vector disagree, the
disagreement is a specification bug and **MUST** be reported as such rather than
resolved silently by either side.

---

## 11. References

- [RFC 2119] Bradner, "Key words for use in RFCs to Indicate Requirement Levels", 1997.
- [RFC 8174] Leiba, "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", 2017.
- [RFC 8032] Josefsson & Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)", 2017.
- [RFC 8785] Rundgren et al., "JSON Canonicalization Scheme (JCS)", 2020.
- [RFC 4648] Josefsson, "The Base16, Base32, and Base64 Data Encodings", 2006.
- [FIPS 180-4] NIST, "Secure Hash Standard", 2015.
- [DID] W3C, "Decentralized Identifiers (DIDs) v1.0", 2022.
- [DID-KEY] W3C CCG, "The did:key Method".
- [MULTIBASE] Multiformats, "Multibase Data Format".
- [ZIP-215] Hopwood, "Explicitly Defining and Modifying Ed25519 Validation Rules".
