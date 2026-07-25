# Security Policy

## Reporting a vulnerability

Report privately through GitHub Security Advisories:

**[Report a vulnerability](https://github.com/das-subha123/agent-mesh-protocol/security/advisories/new)**

Please do not open a public issue for anything that could be exploited before a
fix exists.

A useful report includes what you can manage of: the affected package and
version, what an attacker gains, and the smallest input that demonstrates it.
A failing test against `test-vectors/` is ideal but not required — a clear
description of the reasoning is worth more than a polished proof of concept.

## What to expect

Be aware of what this project actually is before relying on any timeline:

- **One maintainer**, working on this part-time.
- **No SLA.** Best effort, no guaranteed response time.
- **No bug bounty**, and no budget for one.
- **Pre-1.0.** The wire format is versioned `0.1` and may change.
- **Never externally reviewed.** Every specification, every line of both
  implementations, and every test vector was written by a single author and
  reviewed by nobody else.

That last point is the important one. The test suite establishes that the two
implementations agree with each other and with the author's stated intent. It
establishes nothing about whether that intent was correct.

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes — the only released line |
| unreleased `main` | Yes |

Nothing is published to npm or PyPI yet, so there is no deployed version to
patch. This policy exists so that a reporter knows where to send a finding when
that changes.

## Scope

**In scope** — anything that breaks a guarantee argued in
[`docs/SECURITY_SPEC.md`](docs/SECURITY_SPEC.md) §3:

- forging or replaying a signature that verifies
- a delegation chain that widens authority rather than narrowing it
- exercising a credential without holding the key it names
- replaying an invocation past the nonce store
- a manifest whose domain claim is reported as verified without domain control
- a receipt that fabricates an interaction, or grades above what it establishes
- a divergence where one implementation accepts what the other rejects

**Out of scope** — [`docs/SECURITY_SPEC.md`](docs/SECURITY_SPEC.md) §5 lists what
this protocol deliberately does not protect against, in detail and in plain
words. Summarised:

- **Sybil attacks.** Identities are free; fake receipt volume is not prevented.
- **Whitewashing.** A poor record is discarded by generating a new `did:key`.
- **Key compromise.** `did:key` has no revocation. Root key compromise is total.
- **Collusion.** Genuine mutual attestation between colluding parties is real
  evidence of a misleading thing.
- **SSRF via an injected fetcher.** The library never fetches; a caller that
  supplies an unprotected fetcher owns that risk.
- **Multi-process budget enforcement.** The reference ledger is single-process
  and says so; used across processes it grants each one a full budget.

These are documented limitations rather than unknown weaknesses. A report that
one of them exists is not a finding — but a report that one is **worse than
documented**, or that a documented mitigation does not actually work, very much
is.

## Where to look first

If you are reviewing rather than reporting,
[`docs/SECURITY_SPEC.md`](docs/SECURITY_SPEC.md) §8 lists the seven questions
the author would most like answered, ordered by how much they suspect them. The
first two are the delegation matching predicates and JCS canonicalization
injectivity.
