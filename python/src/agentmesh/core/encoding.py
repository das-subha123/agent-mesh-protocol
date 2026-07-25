"""Byte and text codecs used across the ADD Protocol wire format.

Implemented against the specification rather than delegated to ``base64``/
third-party base58 helpers, because ADD-CORE-00 §4 fixes details those helpers
get wrong for our purposes — notably that base64url here is *unpadded*, and
that base58btc must map each leading zero byte to exactly one ``1``.
"""

from __future__ import annotations

import hmac

from .errors import AddError

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_LOOKUP = {char: index for index, char in enumerate(BASE58_ALPHABET)}

BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_BASE64URL_LOOKUP = {char: index for index, char in enumerate(BASE64URL_ALPHABET)}


def bytes_equal(a: bytes, b: bytes) -> bool:
    """Constant-time equality, for comparisons over secret-derived material."""
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# base58btc — required by did:key (W3C), which fixes the encoding we must use.
# ---------------------------------------------------------------------------


def encode_base58btc(data: bytes) -> str:
    if not data:
        return ""

    leading_zeros = 0
    for byte in data:
        if byte != 0:
            break
        leading_zeros += 1

    # Big-endian integer -> base 58. Python's arbitrary-precision ints make this
    # a different algorithm from the byte-wise carry propagation used by the
    # TypeScript implementation, which is a useful independent cross-check.
    number = int.from_bytes(data, "big")
    digits = ""
    while number > 0:
        number, remainder = divmod(number, 58)
        digits = BASE58_ALPHABET[remainder] + digits

    return "1" * leading_zeros + digits


def decode_base58btc(text: str) -> bytes:
    if not text:
        return b""

    leading_ones = 0
    for char in text:
        if char != "1":
            break
        leading_ones += 1

    number = 0
    for position, char in enumerate(text[leading_ones:], start=leading_ones):
        value = _BASE58_LOOKUP.get(char)
        if value is None:
            raise AddError(
                "ENCODING_INVALID",
                f"invalid base58btc character {char!r}",
                position=position,
            )
        number = number * 58 + value

    body = b"" if number == 0 else number.to_bytes((number.bit_length() + 7) // 8, "big")
    return b"\x00" * leading_ones + body


# ---------------------------------------------------------------------------
# base64url (unpadded) — compact and safe inside HTTP headers, which is where
# delegation tokens travel.
# ---------------------------------------------------------------------------


def encode_base64url(data: bytes) -> str:
    out: list[str] = []
    for offset in range(0, len(data), 3):
        chunk = data[offset : offset + 3]
        b0 = chunk[0]
        out.append(BASE64URL_ALPHABET[b0 >> 2])
        if len(chunk) == 1:
            out.append(BASE64URL_ALPHABET[(b0 & 0x03) << 4])
            break
        b1 = chunk[1]
        out.append(BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)])
        if len(chunk) == 2:
            out.append(BASE64URL_ALPHABET[(b1 & 0x0F) << 2])
            break
        b2 = chunk[2]
        out.append(BASE64URL_ALPHABET[((b1 & 0x0F) << 2) | (b2 >> 6)])
        out.append(BASE64URL_ALPHABET[b2 & 0x3F])
    return "".join(out)


def decode_base64url(text: str) -> bytes:
    if len(text) % 4 == 1:
        raise AddError("ENCODING_INVALID", "invalid base64url length")

    out = bytearray()
    buffer = 0
    bits = 0
    for position, char in enumerate(text):
        value = _BASE64URL_LOOKUP.get(char)
        if value is None:
            raise AddError(
                "ENCODING_INVALID",
                f"invalid base64url character {char!r}",
                position=position,
            )
        buffer = (buffer << 6) | value
        bits += 6
        if bits >= 8:
            bits -= 8
            out.append((buffer >> bits) & 0xFF)
    return bytes(out)


# ---------------------------------------------------------------------------
# Multibase — self-describing encodings. ADD uses `u` (base64url) for opaque
# binary on the wire and `z` (base58btc) inside did:key identifiers.
# ---------------------------------------------------------------------------


def encode_multibase(data: bytes, prefix: str = "u") -> str:
    if prefix == "z":
        return "z" + encode_base58btc(data)
    if prefix == "u":
        return "u" + encode_base64url(data)
    raise AddError("ENCODING_INVALID", f"unsupported multibase prefix {prefix!r}")


def decode_multibase(text: str) -> bytes:
    if not text:
        raise AddError("ENCODING_INVALID", "empty multibase value")
    prefix, body = text[0], text[1:]
    if prefix == "u":
        return decode_base64url(body)
    if prefix == "z":
        return decode_base58btc(body)
    raise AddError(
        "ENCODING_INVALID",
        f"unsupported multibase prefix {prefix!r}; ADD supports 'u' and 'z'",
    )


__all__ = [
    "BASE58_ALPHABET",
    "BASE64URL_ALPHABET",
    "bytes_equal",
    "encode_base58btc",
    "decode_base58btc",
    "encode_base64url",
    "decode_base64url",
    "encode_multibase",
    "decode_multibase",
]
