/**
 * Sanity gate for the core's cryptographic assumptions.
 *
 * Two independent checks, because a reference implementation that only agrees
 * with itself proves nothing:
 *   1. RFC 8032 published Ed25519 test vectors.
 *   2. Node's built-in Ed25519 (OpenSSL) vs @noble/ed25519 on the same inputs.
 */

import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, sign as nodeSign, verify as nodeVerify } from 'node:crypto';

import { generateKeyPair, keyPairFromSecretKey, verifySignature, createSigner } from '../packages/core/dist/src/keys.js';
import { publicKeyToDidKey, didKeyToPublicKey } from '../packages/core/dist/src/did.js';

const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');

// --- 1. RFC 8032 §7.1 test vectors ----------------------------------------
const RFC8032 = [
  {
    name: 'TEST 1 (empty message)',
    secret: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    public: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    message: '',
    signature:
      'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
  },
  {
    name: 'TEST 2 (one byte)',
    secret: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
    public: '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
    message: '72',
    signature:
      '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
  },
  {
    name: 'TEST 3 (two bytes)',
    secret: 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
    public: 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
    message: 'af82',
    signature:
      '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
  },
];

for (const v of RFC8032) {
  const kp = keyPairFromSecretKey(hex(v.secret));
  assert.equal(toHex(kp.publicKey), v.public, `${v.name}: public key derivation`);

  const signer = createSigner(kp);
  const sig = await signer.sign(hex(v.message));
  assert.equal(toHex(sig), v.signature, `${v.name}: signature`);
  assert.ok(verifySignature(sig, hex(v.message), kp.publicKey), `${v.name}: verify`);
  console.log(`  ok  RFC 8032 ${v.name}`);
}

// --- 2. Cross-implementation check: @noble vs Node/OpenSSL ------------------
// Node needs DER/PKCS8 wrappers around the raw 32-byte keys.
const PKCS8_ED25519_PREFIX = hex('302e020100300506032b657004220420');
const SPKI_ED25519_PREFIX = hex('302a300506032b6570032100');

function nodePrivateKey(seed) {
  return createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(seed)]),
    format: 'der',
    type: 'pkcs8',
  });
}
function nodePublicKey(pub) {
  return createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(pub)]),
    format: 'der',
    type: 'spki',
  });
}

for (let i = 0; i < 200; i += 1) {
  const kp = generateKeyPair();
  const message = Buffer.from(`add-cross-check-${i}-${'x'.repeat(i)}`);

  const nobleSig = await createSigner(kp).sign(message);
  const opensslSig = nodeSign(null, message, nodePrivateKey(kp.secretKey));

  // Ed25519 is deterministic: both implementations must produce identical bytes.
  assert.equal(toHex(nobleSig), opensslSig.toString('hex'), `iteration ${i}: signatures diverge`);
  assert.ok(nodeVerify(null, message, nodePublicKey(kp.publicKey), Buffer.from(nobleSig)), `iteration ${i}: openssl rejects noble sig`);
  assert.ok(verifySignature(Uint8Array.from(opensslSig), message, kp.publicKey), `iteration ${i}: noble rejects openssl sig`);

  // did:key must round-trip and carry the well-known Ed25519 prefix.
  assert.ok(kp.did.startsWith('did:key:z6Mk'), `iteration ${i}: unexpected did:key prefix ${kp.did}`);
  assert.equal(toHex(didKeyToPublicKey(kp.did)), toHex(kp.publicKey), `iteration ${i}: did:key round-trip`);
  assert.equal(publicKeyToDidKey(kp.publicKey), kp.did, `iteration ${i}: did:key determinism`);
}
console.log('  ok  @noble/ed25519 matches Node/OpenSSL over 200 random keypairs');
console.log('  ok  did:key round-trips and uses the z6Mk prefix');

console.log('\nAll cryptographic assumptions validated.');
