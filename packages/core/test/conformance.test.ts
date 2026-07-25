/**
 * ADD-CORE-00 conformance suite for the TypeScript implementation.
 *
 * Every assertion here is driven by `test-vectors/core/`, the same files the
 * Python implementation runs against. A change that passes one language's suite
 * but not the other's is a spec bug, not a port bug.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  encodeBase58btc,
  decodeBase58btc,
  encodeBase64url,
  decodeBase64url,
  encodeMultibase,
  decodeMultibase,
  canonicalize,
  publicKeyToDidKey,
  didKeyToPublicKey,
  isDidKey,
  keyPairFromSecretKey,
  createSigner,
  signEnvelope,
  verifyEnvelope,
  envelopeSigningInput,
  envelopeDigest,
  isAddError,
  AddError,
  type JsonValue,
  type UnsignedEnvelope,
} from '../src/index.js';

// dist/test/ -> dist/ -> core/ -> packages/ -> repo root
const VECTOR_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..', 'test-vectors', 'core');

function loadVectors<T>(file: string): T {
  return JSON.parse(readFileSync(join(VECTOR_DIR, file), 'utf8')) as T;
}

const fromHex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, 'hex'));
const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');

/** Runs `fn` and returns the AddError code it threw, or fails the test. */
function expectAddErrorCode(fn: () => unknown, context: string): string {
  try {
    fn();
  } catch (error) {
    assert.ok(isAddError(error), `${context}: expected AddError, got ${String(error)}`);
    return (error as AddError).code;
  }
  assert.fail(`${context}: expected a throw, but the call succeeded`);
}

async function expectAsyncAddErrorCode(fn: () => Promise<unknown>, context: string): Promise<string> {
  try {
    await fn();
  } catch (error) {
    assert.ok(isAddError(error), `${context}: expected AddError, got ${String(error)}`);
    return (error as AddError).code;
  }
  assert.fail(`${context}: expected a rejection, but the call resolved`);
}

// ---------------------------------------------------------------------------

describe('ADD-CORE-00 §4.1 base58btc', () => {
  const { vectors } = loadVectors<{ vectors: { name: string; hex: string; encoded: string }[] }>('base58btc.json');

  for (const v of vectors) {
    it(`encodes ${v.name}`, () => {
      assert.equal(encodeBase58btc(fromHex(v.hex)), v.encoded);
    });
    it(`decodes ${v.name}`, () => {
      assert.equal(toHex(decodeBase58btc(v.encoded)), v.hex);
    });
  }

  it('rejects characters outside the alphabet', () => {
    // 0, I, O, and l are excluded precisely because they are visually ambiguous.
    for (const bad of ['0', 'I', 'O', 'l', '+', '/']) {
      assert.equal(expectAddErrorCode(() => decodeBase58btc(`1${bad}`), `char ${bad}`), 'ENCODING_INVALID');
    }
  });
});

describe('ADD-CORE-00 §4.2 base64url', () => {
  const { vectors } = loadVectors<{ vectors: { name: string; hex: string; encoded: string }[] }>('base64url.json');

  for (const v of vectors) {
    it(`encodes ${v.name}`, () => {
      assert.equal(encodeBase64url(fromHex(v.hex)), v.encoded);
    });
    it(`decodes ${v.name}`, () => {
      assert.equal(toHex(decodeBase64url(v.encoded)), v.hex);
    });
  }

  it('never emits padding', () => {
    for (let n = 0; n < 32; n += 1) {
      assert.ok(!encodeBase64url(new Uint8Array(n)).includes('='), `padding leaked at length ${n}`);
    }
  });

  it('rejects a length that is impossible without padding', () => {
    assert.equal(expectAddErrorCode(() => decodeBase64url('Zm9vYg=='), 'padded input'), 'ENCODING_INVALID');
    assert.equal(expectAddErrorCode(() => decodeBase64url('Z'), 'length % 4 == 1'), 'ENCODING_INVALID');
  });

  it('rejects the standard-base64 characters it replaces', () => {
    assert.equal(expectAddErrorCode(() => decodeBase64url('ab+d'), 'plus'), 'ENCODING_INVALID');
    assert.equal(expectAddErrorCode(() => decodeBase64url('ab/d'), 'slash'), 'ENCODING_INVALID');
  });
});

describe('ADD-CORE-00 §4.3 multibase', () => {
  it("defaults to 'u' for core binary values", () => {
    assert.equal(encodeMultibase(fromHex('666f6f')), 'uZm9v');
  });

  it("round-trips both 'u' and 'z'", () => {
    const bytes = fromHex('00ff10abcdef');
    for (const prefix of ['u', 'z'] as const) {
      assert.equal(toHex(decodeMultibase(encodeMultibase(bytes, prefix))), toHex(bytes));
    }
  });

  it('rejects any other prefix', () => {
    assert.equal(expectAddErrorCode(() => decodeMultibase('bZm9v'), 'base32 prefix'), 'ENCODING_INVALID');
    assert.equal(expectAddErrorCode(() => decodeMultibase(''), 'empty'), 'ENCODING_INVALID');
  });
});

describe('ADD-CORE-00 §6.1 JCS canonicalization', () => {
  const { vectors } = loadVectors<{ vectors: { name: string; value: JsonValue; canonical: string }[] }>('jcs.json');

  for (const v of vectors) {
    it(`canonicalizes ${v.name}`, () => {
      assert.equal(canonicalize(v.value), v.canonical);
    });
  }

  it('is stable across differing insertion order', () => {
    const a = { z: 1, m: { b: 2, a: 3 }, a: [4, 5] };
    const b = { a: [4, 5], z: 1, m: { a: 3, b: 2 } };
    assert.equal(canonicalize(a), canonicalize(b));
  });

  it('rejects non-finite numbers rather than coercing them to null', () => {
    // JSON.stringify would emit `null` here, letting two distinct payloads
    // collapse onto one signature.
    for (const value of [NaN, Infinity, -Infinity]) {
      assert.equal(expectAddErrorCode(() => canonicalize({ v: value }), `value ${value}`), 'CANONICALIZATION_FAILED');
    }
  });

  it('rejects circular references', () => {
    const cyclic: Record<string, unknown> = {};
    cyclic['self'] = cyclic;
    assert.equal(expectAddErrorCode(() => canonicalize(cyclic), 'cycle'), 'CANONICALIZATION_FAILED');
  });

  it('rejects types with no JSON representation', () => {
    for (const value of [() => 0, Symbol('s'), 1n, new Date(0), new Map()]) {
      assert.equal(
        expectAddErrorCode(() => canonicalize({ v: value }), `type ${typeof value}`),
        'CANONICALIZATION_FAILED',
      );
    }
  });

  it('drops undefined members but keeps null', () => {
    assert.equal(canonicalize({ a: undefined, b: null }), '{"b":null}');
  });
});

describe('ADD-CORE-00 §3 did:key', () => {
  const { vectors, invalid } = loadVectors<{
    vectors: { name: string; publicKeyHex: string; did: string }[];
    invalid: { name: string; did: string; expectedError: string }[];
  }>('did-key.json');

  for (const v of vectors) {
    it(`encodes ${v.name}`, () => {
      assert.equal(publicKeyToDidKey(fromHex(v.publicKeyHex)), v.did);
    });
    it(`decodes ${v.name}`, () => {
      assert.equal(toHex(didKeyToPublicKey(v.did)), v.publicKeyHex);
    });
  }

  for (const v of invalid) {
    it(`rejects ${v.name}`, () => {
      assert.equal(expectAddErrorCode(() => didKeyToPublicKey(v.did), v.name), v.expectedError);
      assert.equal(isDidKey(v.did), false);
    });
  }

  it('strips a verification-method fragment', () => {
    const did = vectors[0]!.did;
    assert.equal(toHex(didKeyToPublicKey(`${did}#${did.slice('did:key:'.length)}`)), vectors[0]!.publicKeyHex);
  });

  it('rejects a public key of the wrong length', () => {
    assert.equal(expectAddErrorCode(() => publicKeyToDidKey(new Uint8Array(31)), 'short key'), 'KEY_INVALID');
    assert.equal(expectAddErrorCode(() => publicKeyToDidKey(new Uint8Array(33)), 'long key'), 'KEY_INVALID');
  });
});

describe('ADD-CORE-00 §5-§7 signed envelopes', () => {
  interface EnvelopeVector {
    name: string;
    secretKeyHex: string;
    unsigned: UnsignedEnvelope<JsonValue>;
    expected: {
      canonical: string;
      signingInputUtf8: string;
      signingInputHex: string;
      digest: string;
      sig: string;
      signed: Record<string, unknown>;
    };
  }
  const { vectors } = loadVectors<{ vectors: EnvelopeVector[] }>('envelope.json');

  for (const v of vectors) {
    it(`reproduces the signing input for ${v.name}`, () => {
      assert.equal(canonicalize(v.unsigned as unknown as JsonValue), v.expected.canonical);
      assert.equal(toHex(envelopeSigningInput(v.unsigned)), v.expected.signingInputHex);
      assert.equal(Buffer.from(envelopeSigningInput(v.unsigned)).toString('utf8'), v.expected.signingInputUtf8);
    });

    it(`reproduces the digest for ${v.name}`, () => {
      assert.equal(envelopeDigest(v.unsigned), v.expected.digest);
    });

    it(`reproduces the signature for ${v.name}`, async () => {
      const signer = createSigner(keyPairFromSecretKey(fromHex(v.secretKeyHex)));
      const signed = await signEnvelope(signer, v.unsigned.typ, v.unsigned.payload, { iat: v.unsigned.iat });
      assert.deepEqual(signed, v.expected.signed);
    });

    it(`verifies ${v.name}`, async () => {
      const result = await verifyEnvelope(v.expected.signed, { now: v.unsigned.iat + 10 });
      assert.equal(result.issuer, v.unsigned.iss);
      assert.deepEqual(result.payload, v.unsigned.payload);
    });
  }

  it('derives the issuer DID from the signing key', async () => {
    const keyPair = keyPairFromSecretKey(fromHex(vectors[0]!.secretKeyHex));
    const signed = await signEnvelope(createSigner(keyPair), 'com.example/t', { a: 1 });
    assert.equal(signed.iss, keyPair.did);
  });
});

describe('ADD-CORE-00 §7 verification rejects invalid envelopes', () => {
  const { vectors, verifyAtUnixSeconds } = loadVectors<{
    verifyAtUnixSeconds: number;
    vectors: { name: string; envelope: unknown; expectedError: string }[];
  }>('envelope-invalid.json');

  for (const v of vectors) {
    it(`rejects ${v.name} with ${v.expectedError}`, async () => {
      const code = await expectAsyncAddErrorCode(
        () => verifyEnvelope(v.envelope, { now: verifyAtUnixSeconds }),
        v.name,
      );
      assert.equal(code, v.expectedError);
    });
  }
});

describe('ADD-CORE-00 §7 freshness and caller expectations', () => {
  const seed = fromHex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  const keyPair = keyPairFromSecretKey(seed);
  const signer = createSigner(keyPair);
  const iat = 1750000000;

  const signedEnvelope = () => signEnvelope(signer, 'add/delegation', { ok: true }, { iat });

  it('accepts an envelope inside the default clock skew', async () => {
    const env = await signedEnvelope();
    await verifyEnvelope(env, { now: iat + 30 });
  });

  it('rejects an envelope issued beyond the clock skew', async () => {
    const env = await signedEnvelope();
    const code = await expectAsyncAddErrorCode(() => verifyEnvelope(env, { now: iat - 120 }), 'future iat');
    assert.equal(code, 'CLOCK_SKEW');
  });

  it('rejects an envelope older than maxAgeSeconds', async () => {
    const env = await signedEnvelope();
    const code = await expectAsyncAddErrorCode(
      () => verifyEnvelope(env, { now: iat + 500, maxAgeSeconds: 300 }),
      'stale',
    );
    assert.equal(code, 'CLOCK_SKEW');
  });

  it('enforces expectedType', async () => {
    const env = await signedEnvelope();
    const code = await expectAsyncAddErrorCode(
      () => verifyEnvelope(env, { now: iat, expectedType: 'add/receipt' }),
      'type',
    );
    assert.equal(code, 'ENVELOPE_TYPE_MISMATCH');
  });

  it('enforces expectedIssuer', async () => {
    const env = await signedEnvelope();
    const code = await expectAsyncAddErrorCode(
      () => verifyEnvelope(env, { now: iat, expectedIssuer: 'did:key:z6MkOther' }),
      'issuer',
    );
    assert.equal(code, 'ISSUER_MISMATCH');
  });
});
