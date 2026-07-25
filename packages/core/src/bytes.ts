/**
 * Byte and text codecs used across the ADD Protocol wire format.
 *
 * Everything here is dependency-free and runtime-agnostic (Node, Deno, Bun,
 * browsers) so that the reference implementation imposes no platform floor on
 * anyone porting the spec.
 */

import { AddError } from './errors.js';

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_LOOKUP: ReadonlyMap<string, number> = new Map(
  [...BASE58_ALPHABET].map((char, index) => [char, index]),
);

const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const BASE64URL_LOOKUP: ReadonlyMap<string, number> = new Map(
  [...BASE64URL_ALPHABET].map((char, index) => [char, index]),
);

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export function utf8ToBytes(text: string): Uint8Array {
  return utf8Encoder.encode(text);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  try {
    return utf8Decoder.decode(bytes);
  } catch {
    throw new AddError('ENCODING_INVALID', 'byte sequence is not valid UTF-8');
  }
}

export function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

/**
 * Length-independent equality check.
 *
 * Comparisons on secret-derived material must not leak a match prefix through
 * timing, so this always walks the full length of the longer input.
 */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  const max = Math.max(a.length, b.length);
  for (let i = 0; i < max; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

// ---------------------------------------------------------------------------
// base58btc — required by did:key (W3C), which fixes the encoding we must use.
// ---------------------------------------------------------------------------

export function encodeBase58btc(bytes: Uint8Array): string {
  if (bytes.length === 0) return '';

  // Count leading zero bytes; each maps to one leading '1' in the output.
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros += 1;
  }

  // Repeated division of the big-endian integer by 58, accumulated little-endian.
  const digits: number[] = [];
  for (let i = leadingZeros; i < bytes.length; i += 1) {
    let carry = bytes[i] as number;
    for (let j = 0; j < digits.length; j += 1) {
      carry += (digits[j] as number) << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }

  let out = '1'.repeat(leadingZeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    out += BASE58_ALPHABET[digits[i] as number];
  }
  return out;
}

export function decodeBase58btc(text: string): Uint8Array {
  if (text.length === 0) return new Uint8Array(0);

  let leadingOnes = 0;
  while (leadingOnes < text.length && text[leadingOnes] === '1') {
    leadingOnes += 1;
  }

  const bytes: number[] = [];
  for (let i = leadingOnes; i < text.length; i += 1) {
    const char = text[i] as string;
    const value = BASE58_LOOKUP.get(char);
    if (value === undefined) {
      throw new AddError('ENCODING_INVALID', `invalid base58btc character ${JSON.stringify(char)}`, {
        position: i,
      });
    }
    let carry = value;
    for (let j = 0; j < bytes.length; j += 1) {
      carry += (bytes[j] as number) * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  const out = new Uint8Array(leadingOnes + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out[leadingOnes + i] = bytes[bytes.length - 1 - i] as number;
  }
  return out;
}

// ---------------------------------------------------------------------------
// base64url (unpadded) — compact and safe inside HTTP headers, which is where
// delegation tokens travel.
// ---------------------------------------------------------------------------

export function encodeBase64url(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] as number;
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];

    out += BASE64URL_ALPHABET[b0 >> 2];
    if (b1 === undefined) {
      out += BASE64URL_ALPHABET[(b0 & 0x03) << 4];
      break;
    }
    out += BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    if (b2 === undefined) {
      out += BASE64URL_ALPHABET[(b1 & 0x0f) << 2];
      break;
    }
    out += BASE64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
    out += BASE64URL_ALPHABET[b2 & 0x3f];
  }
  return out;
}

export function decodeBase64url(text: string): Uint8Array {
  if (text.length % 4 === 1) {
    throw new AddError('ENCODING_INVALID', 'invalid base64url length');
  }

  const fullGroups = Math.floor(text.length / 4);
  const remainder = text.length % 4;
  const byteLength = fullGroups * 3 + (remainder === 0 ? 0 : remainder - 1);
  const out = new Uint8Array(byteLength);

  let outIndex = 0;
  let buffer = 0;
  let bitsInBuffer = 0;

  for (let i = 0; i < text.length; i += 1) {
    const char = text[i] as string;
    const value = BASE64URL_LOOKUP.get(char);
    if (value === undefined) {
      throw new AddError('ENCODING_INVALID', `invalid base64url character ${JSON.stringify(char)}`, {
        position: i,
      });
    }
    buffer = (buffer << 6) | value;
    bitsInBuffer += 6;
    if (bitsInBuffer >= 8) {
      bitsInBuffer -= 8;
      out[outIndex] = (buffer >> bitsInBuffer) & 0xff;
      outIndex += 1;
    }
  }

  return out;
}

// ---------------------------------------------------------------------------
// Multibase — self-describing encodings. ADD uses `u` (base64url) for opaque
// binary on the wire and `z` (base58btc) inside did:key identifiers.
// ---------------------------------------------------------------------------

export type MultibasePrefix = 'u' | 'z';

export function encodeMultibase(bytes: Uint8Array, prefix: MultibasePrefix = 'u'): string {
  return prefix === 'z' ? `z${encodeBase58btc(bytes)}` : `u${encodeBase64url(bytes)}`;
}

export function decodeMultibase(text: string): Uint8Array {
  const prefix = text[0];
  const body = text.slice(1);
  switch (prefix) {
    case 'u':
      return decodeBase64url(body);
    case 'z':
      return decodeBase58btc(body);
    default:
      throw new AddError(
        'ENCODING_INVALID',
        `unsupported multibase prefix ${JSON.stringify(prefix ?? '')}; ADD supports 'u' and 'z'`,
      );
  }
}
