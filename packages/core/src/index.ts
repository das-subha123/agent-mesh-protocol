/**
 * `@agentmesh/core` — identity and signing primitives for the ADD Protocol.
 *
 * ADD (Agent Discovery, Delegation & Trust) is an overlay that sits above A2A
 * and MCP. Its three layers — discovery, capability delegation, and attestation
 * — all reduce to the same two operations: name an agent by a DID, and sign a
 * structured statement it can make. Those live here.
 */

export { AddError, isAddError, type AddErrorCode } from './errors.js';

export {
  utf8ToBytes,
  bytesToUtf8,
  concatBytes,
  bytesEqual,
  encodeBase58btc,
  decodeBase58btc,
  encodeBase64url,
  decodeBase64url,
  encodeMultibase,
  decodeMultibase,
  type MultibasePrefix,
} from './bytes.js';

export { canonicalize, type JsonValue } from './jcs.js';

export {
  publicKeyToDidKey,
  didKeyToPublicKey,
  didKeyVerificationMethod,
  isDidKey,
  ED25519_PUBLIC_KEY_LENGTH,
  type DidKey,
} from './did.js';

export {
  generateKeyPair,
  generateSigner,
  keyPairFromSecretKey,
  createSigner,
  exportSecretKey,
  importSecretKey,
  verifySignature,
  ED25519_SECRET_KEY_LENGTH,
  ED25519_SIGNATURE_LENGTH,
  type KeyPair,
  type Signer,
} from './keys.js';

export {
  ADD_VERSION,
  DEFAULT_CLOCK_SKEW_SECONDS,
  nowSeconds,
  signEnvelope,
  verifyEnvelope,
  envelopeSigningInput,
  envelopeDigest,
  type UnsignedEnvelope,
  type SignedEnvelope,
  type SignEnvelopeOptions,
  type VerifyEnvelopeOptions,
  type VerifiedEnvelope,
} from './envelope.js';
