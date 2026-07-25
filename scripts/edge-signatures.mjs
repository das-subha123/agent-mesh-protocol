/**
 * Ed25519 edge-case agreement check.
 *
 * The interop harness only ever exchanges honestly-produced signatures, so it
 * cannot detect a case where the two implementations disagree about whether a
 * *malformed* signature is valid. They use different libraries — @noble/ed25519
 * in TypeScript, OpenSSL via `cryptography` in Python — and those libraries make
 * different choices at the edges (RFC 8032 vs ZIP-215 validation rules).
 *
 * A divergence here would be a real interoperability and security problem: one
 * implementation would accept an envelope the other rejects, so a delegation
 * could be honoured by one verifier and refused by another.
 *
 * Emits JSON so the Python side can compare against exactly these cases.
 */

import { writeFileSync } from 'node:fs';

import { generateKeyPair, verifySignature, createSigner, utf8ToBytes } from '../packages/core/dist/src/index.js';

const L = 2n ** 252n + 27742317777372353535851937790883648493n;

const toHex = (b) => Buffer.from(b).toString('hex');
const fromHex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));

function scalarToLe(n) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) out[i] = Number((n >> BigInt(8 * i)) & 0xffn);
  return out;
}
function leToScalar(bytes) {
  let n = 0n;
  for (let i = 31; i >= 0; i -= 1) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

const message = utf8ToBytes('ADD edge-case probe');
const keyPair = generateKeyPair();
const signature = await createSigner(keyPair).sign(message);

const cases = [];

// 0. Control: an honest signature must verify everywhere.
cases.push({ name: 'valid signature', publicKey: toHex(keyPair.publicKey), signature: toHex(signature) });

// 1. Non-canonical S: S + L is congruent mod L but is not the canonical
//    encoding. RFC 8032 requires S < L, so this must be rejected.
{
  const R = signature.slice(0, 32);
  const S = leToScalar(signature.slice(32));
  const malleable = new Uint8Array(64);
  malleable.set(R, 0);
  malleable.set(scalarToLe(S + L), 32);
  cases.push({
    name: 'non-canonical S (S + L)',
    publicKey: toHex(keyPair.publicKey),
    signature: toHex(malleable),
  });
}

// 2. S with the high bit set — another non-canonical encoding.
{
  const tweaked = Uint8Array.from(signature);
  tweaked[63] |= 0x80;
  cases.push({
    name: 'S with high bit set',
    publicKey: toHex(keyPair.publicKey),
    signature: toHex(tweaked),
  });
}

// 3. Small-order public key. This is where RFC 8032 and ZIP-215 differ most.
cases.push({
  name: 'small-order public key (all zero)',
  publicKey: '00'.repeat(32),
  signature: toHex(signature),
});

// 4. Small-order public key, the canonical order-8 point.
cases.push({
  name: 'small-order public key (order 8)',
  publicKey: 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  signature: toHex(signature),
});

// 5. All-zero signature against a real key.
cases.push({
  name: 'all-zero signature',
  publicKey: toHex(keyPair.publicKey),
  signature: '00'.repeat(64),
});

const results = cases.map((c) => ({
  ...c,
  typescript: verifySignature(fromHex(c.signature), message, fromHex(c.publicKey)),
}));

writeFileSync(
  process.argv[2] ?? 'edge-signatures.json',
  JSON.stringify({ messageHex: toHex(message), cases: results }, null, 2),
  'utf8',
);

console.log('TypeScript (@noble/ed25519):');
for (const r of results) {
  console.log(`  ${r.typescript ? 'ACCEPT' : 'reject'}  ${r.name}`);
}
