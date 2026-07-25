# Contributing

Thanks for looking at this. The rules below are short, and most of them exist
because breaking them produces a bug that no test catches.

## The one rule that matters

**The specification is the primary artifact. Code implements it.**

A change to the wire format — anything that alters the bytes a signature covers —
needs four things **in the same pull request**:

1. the specification change, in `spec/`
2. regenerated test vectors, in `test-vectors/`
3. the TypeScript implementation
4. the Python implementation

A PR that changes one implementation's behaviour without the other is not a
partial contribution; it is a break. The two languages are held byte-identical
by the interop suite, and that property is the reason this is a protocol rather
than a library.

## Getting set up

```bash
npm install
pip install -e "./python[dev]"
```

```bash
npm test          # 419 TypeScript tests + three asserted examples
npm run test:py   # 389 Python tests
npm run interop   # cross-language, all four layers + Ed25519 edge cases
npm run validate  # RFC 8032 vectors, @noble vs Node/OpenSSL
npm run test:all  # all of the above
```

Run `npm run test:all` before opening a PR. CI runs the same thing across Node
20/22 and Python 3.10–3.13.

## Test vectors are generated, never hand-edited

`test-vectors/` is produced by `scripts/generate-*-vectors.mjs` and is
**normative**. CI regenerates every set and fails on any diff.

If a vector needs to change, change the generator. If you find yourself editing
a `.json` file under `test-vectors/` directly, something has gone wrong — either
the generator is wrong, or the change you are making is a specification change
that has not been written down yet.

Expected values in the generators are **hand-authored from the specification and
then asserted against the implementation**, not captured from whatever the code
happens to produce. A vector derived from the code only restates the code, and
proves nothing. This has already caught real errors — including a Wilson score
figure and an RFC 8032 signature that were both wrong in the prose.

## Where things live

```
spec/                    Normative specifications
docs/SECURITY_SPEC.md    Threat model and audit boundary map
test-vectors/            Normative conformance vectors (generated)
packages/core/           Identity, canonicalization, signed envelopes
packages/delegation/     Capability chains and invocation binding
packages/manifest/       Agent manifests and discovery
packages/trust/          Receipts and attestation
packages/cli/            The `add-mesh` command
packages/adapters/       Client adapters and provider middleware
python/src/add_mesh/     The Python implementation, mirroring the above
examples/                Runnable, asserted walkthroughs
```

## Conventions worth knowing

**Say what a thing does not establish.** A verified envelope is not an
authorized request. A signed manifest does not prove domain control. An
uncorroborated receipt is not evidence. Where an API could be misread as
stronger than it is, the code and the docs say so explicitly. Keep doing that —
it is the difference between a protocol people use correctly and one they use
confidently.

**Fail closed, and say why.** Unknown caveat types are rejected, stateful
caveats without a ledger are rejected, and there is no default set of trusted
roots. Each of those carries a comment explaining what softening it would cost.
If you add a rule of this shape, explain the consequence rather than the
mechanism.

**"Argued", not "proved".** Nothing here is formally verified.
`docs/SECURITY_SPEC.md` uses those two words carefully, and prose elsewhere
should not claim more than it does.

**Money is integers.** Amounts are minor units of an ISO 4217 currency — `$0.05`
is `{ currency: 'USD', amountMinor: 5 }`. Floats are rejected at API boundaries.
Binary floating point cannot represent decimal currency exactly, and a signed
authorization is the last place a rounding discrepancy belongs.

## Common changes

**Adding an error code.** Add it to the relevant spec's error table, to the
error-code union in that package's `index.ts`, and to the Python module. If the
provider middleware should map it to a particular HTTP status, add it to
`statusForCode` / `status_for_code` in both languages.

**Adding a caveat type.** Implement a `CaveatHandler` in both languages and
register it. Note that verifiers without your handler will *reject* tokens
carrying it — that is the intended upgrade path, not a bug.

**Adding a framework adapter.** The guarded-call core is framework-agnostic and
lives in `packages/adapters/langchain/src/guard.ts` and
`python/src/add_mesh/adapters/guard.py`. An adapter should be only the binding:
the code that knows how that framework invokes a tool. If you find yourself
changing the core to support a framework, say so in the PR — it may be the right
change, but it is a change to something two other adapters depend on.

**Adding a spec section.** Number it, and update any cross-references. Sections
are referenced from code comments and error messages.

## Pull requests

- One concern per PR.
- Explain **why**, not just what. The commit history here is written to be read
  later; a diff shows what changed, and the message should say what it cost or
  what it prevents.
- If you found a bug in the spec rather than the code, say so — that is more
  valuable than a code fix, and it happens more often than you would think.

## Security

Do not open a public issue for anything exploitable. See
[SECURITY.md](SECURITY.md).

## Licence

Contributions are accepted under [Apache-2.0](LICENSE), matching the project.
