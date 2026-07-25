"""JSON Canonicalization Scheme (RFC 8785) for Python.

Two details make this more than a call to ``json.dumps(sort_keys=True)``, and
both are places where a naive port silently diverges from the TypeScript
implementation and produces a different signature over the same payload:

1. **Number formatting.** RFC 8785 mandates ECMAScript's ``Number::toString``.
   Python's ``repr`` is close but not equal: it emits ``1.0`` where ECMAScript
   emits ``1``, ``1e-07`` where ECMAScript emits ``1e-7``, and ``1e+20`` where
   ECMAScript emits ``100000000000000000000``. The algorithm from ECMA-262
   §6.1.6.1.20 is therefore implemented directly below.

2. **Key ordering.** RFC 8785 sorts by UTF-16 code unit. Python compares
   strings by code point, and the two orders disagree for non-BMP characters:
   U+1F600 is above U+FFFD by code point, but its UTF-16 encoding starts with
   the surrogate 0xD83D, which is *below* 0xFFFD. Keys are therefore sorted by
   their UTF-16 big-endian encoding.
"""

from __future__ import annotations

import math
from typing import Any

from .errors import AddError

_SHORT_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def canonicalize(value: Any) -> str:
    """Serialize ``value`` to its RFC 8785 canonical form."""
    return _serialize(value, set(), "")


def _serialize(value: Any, seen: set[int], path: str) -> str:
    where = path or "<root>"

    if value is None:
        return "null"

    # bool must be checked before int: in Python, bool is a subclass of int.
    if isinstance(value, bool):
        return "true" if value else "false"

    if isinstance(value, (int, float)):
        return _format_number(value, where)

    if isinstance(value, str):
        return _escape_string(value)

    if isinstance(value, (list, tuple)):
        if id(value) in seen:
            raise AddError("CANONICALIZATION_FAILED", f"circular reference at {where}", path=path)
        seen.add(id(value))
        try:
            items = [_serialize(item, seen, f"{path}[{i}]") for i, item in enumerate(value)]
        finally:
            seen.discard(id(value))
        return "[" + ",".join(items) + "]"

    if isinstance(value, dict):
        if id(value) in seen:
            raise AddError("CANONICALIZATION_FAILED", f"circular reference at {where}", path=path)
        seen.add(id(value))
        try:
            for key in value:
                if not isinstance(key, str):
                    raise AddError(
                        "CANONICALIZATION_FAILED",
                        f"object keys must be strings; got {type(key).__name__} at {where}",
                        path=path,
                    )
            # Note that `None` members are kept: `None` is JSON `null`, not an
            # absent member. Python has no equivalent of JavaScript's
            # `undefined`, which is the value JCS drops.
            members = [
                f"{_escape_string(key)}:{_serialize(value[key], seen, f'{path}.{key}')}"
                for key in sorted(value, key=_utf16_sort_key)
            ]
        finally:
            seen.discard(id(value))
        return "{" + ",".join(members) + "}"

    raise AddError(
        "CANONICALIZATION_FAILED",
        f"value of type {type(value).__name__} cannot be canonicalized at {where}",
        path=path,
    )


def _utf16_sort_key(key: str) -> bytes:
    """Order keys by UTF-16 code unit, as RFC 8785 requires.

    ``surrogatepass`` keeps lone surrogates encodable rather than raising, so a
    malformed-but-present key still sorts deterministically instead of crashing
    the signer.
    """
    return key.encode("utf-16-be", errors="surrogatepass")


def _escape_string(value: str) -> str:
    out = ['"']
    for char in value:
        escape = _SHORT_ESCAPES.get(char)
        if escape is not None:
            out.append(escape)
            continue
        code = ord(char)
        # Control characters, and lone surrogates, use the \\u form with
        # lowercase hex — matching what JSON.stringify emits.
        if code < 0x20 or 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _format_number(value: int | float, where: str) -> str:
    """ECMAScript ``Number::toString`` (ECMA-262 §6.1.6.1.20).

    Every JSON number is an IEEE-754 double under RFC 8785, so Python ints are
    converted to float first. That reproduces ECMAScript exactly, including its
    precision loss beyond 2^53 — a divergence here would mean two
    implementations signing the same payload with different bytes.
    """
    try:
        number = float(value)
    except OverflowError:
        # Mirrors ECMAScript, where such a literal becomes Infinity.
        raise AddError(
            "CANONICALIZATION_FAILED",
            f"number is too large to represent as a double at {where}",
        ) from None

    if math.isnan(number) or math.isinf(number):
        raise AddError(
            "CANONICALIZATION_FAILED",
            f"non-finite number cannot be canonicalized at {where}",
            value=str(number),
        )

    # Covers -0.0, which must have exactly one encoding.
    if number == 0:
        return "0"
    if number < 0:
        return "-" + _format_number(-number, where)

    # repr() gives the shortest round-tripping decimal, which is the digit
    # string `s` and exponent ECMAScript's algorithm is defined in terms of.
    text = repr(number)
    if "e" in text:
        mantissa, exponent_text = text.split("e")
        exponent = int(exponent_text)
    else:
        mantissa, exponent = text, 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".")
    else:
        int_part, frac_part = mantissa, ""

    digits = int_part + frac_part
    # value == 0.<digits> x 10^n
    n = len(int_part) + exponent

    without_leading = digits.lstrip("0")
    n -= len(digits) - len(without_leading)
    s = without_leading.rstrip("0")
    if not s:
        return "0"
    k = len(s)

    if k <= n <= 21:
        return s + "0" * (n - k)
    if 0 < n <= 21:
        return s[:n] + "." + s[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + s

    e = n - 1
    sign = "+" if e >= 0 else "-"
    if k == 1:
        return f"{s}e{sign}{abs(e)}"
    return f"{s[0]}.{s[1:]}e{sign}{abs(e)}"


__all__ = ["canonicalize"]
