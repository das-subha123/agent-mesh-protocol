"""Cross-language interop harness (Python side).

Usage:
    python scripts/interop.py emit  <out.json> [count]
    python scripts/interop.py check <in.json>

`emit` produces randomly generated signed envelopes. `check` verifies envelopes
produced by the *other* implementation and, crucially, re-signs each payload
with the same seed to assert the two implementations produce byte-identical
signatures — not merely mutually acceptable ones.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python" / "src"))

from agentmesh.core import (  # noqa: E402
    canonicalize,
    create_signer,
    envelope_digest,
    envelope_signing_input,
    generate_key_pair,
    key_pair_from_secret_key,
    sign_envelope,
    verify_envelope,
)

# Characters chosen to exercise escaping, non-BMP handling, and key ordering.
ALPHABET = "abzAZ09 _-/\\\"\n\t" + "ä€�\U0001f600\U00010000"


def random_string(rng: random.Random) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 12)))


def random_value(rng: random.Random, depth: int = 0):
    choices = ["null", "bool", "int", "float", "str"]
    if depth < 3:
        choices += ["list", "dict"]
    kind = rng.choice(choices)
    if kind == "null":
        return None
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "int":
        return rng.randint(-(2**53) + 1, 2**53 - 1)
    if kind == "float":
        return rng.choice([rng.uniform(-1e6, 1e6), 0.1, -0.0, 1e-7, 1e21, 1e30, 2.5])
    if kind == "str":
        return random_string(rng)
    if kind == "list":
        return [random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {random_string(rng): random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))}


def emit(path: Path, count: int) -> None:
    rng = random.Random(20260725)
    cases = []
    for i in range(count):
        key_pair = generate_key_pair()
        signer = create_signer(key_pair)
        typ = rng.choice(["add/delegation", "add/manifest", "add/receipt", "com.example/x"])
        payload = random_value(rng)
        iat = rng.randint(0, 2_000_000_000)
        signed = sign_envelope(signer, typ, payload, iat=iat)
        cases.append(
            {
                "index": i,
                "secretKeyHex": key_pair.secret_key.hex(),
                "signed": signed,
                "canonical": canonicalize({k: signed[k] for k in ("add", "typ", "iss", "iat", "payload")}),
                "digest": envelope_digest(signed),
                "signingInputHex": envelope_signing_input(signed).hex(),
            }
        )
    path.write_text(json.dumps({"producer": "python", "cases": cases}, ensure_ascii=False), encoding="utf-8")
    print(f"python: emitted {len(cases)} envelopes -> {path.name}")


def check(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))
    cases = doc["cases"]
    for case in cases:
        signed = case["signed"]
        index = case["index"]

        # 1. The envelope the other implementation signed must verify here.
        result = verify_envelope(signed, now=signed["iat"] + 5)
        assert result.issuer == signed["iss"], f"case {index}: issuer mismatch"

        # 2. Both implementations must agree on the exact signed bytes.
        unsigned = {k: signed[k] for k in ("add", "typ", "iss", "iat", "payload")}
        assert canonicalize(unsigned) == case["canonical"], f"case {index}: canonical form differs"
        assert envelope_signing_input(signed).hex() == case["signingInputHex"], (
            f"case {index}: signing input differs"
        )
        assert envelope_digest(signed) == case["digest"], f"case {index}: digest differs"

        # 3. Re-signing the same payload with the same seed must reproduce the
        #    signature byte for byte, not merely produce another valid one.
        signer = create_signer(key_pair_from_secret_key(bytes.fromhex(case["secretKeyHex"])))
        resigned = sign_envelope(signer, signed["typ"], signed["payload"], iat=signed["iat"])
        assert resigned == signed, f"case {index}: re-signed envelope differs"

    print(f"python: verified {len(cases)} envelopes from {doc['producer']} - all identical")


if __name__ == "__main__":
    mode = sys.argv[1]
    target = Path(sys.argv[2])
    if mode == "emit":
        emit(target, int(sys.argv[3]) if len(sys.argv) > 3 else 100)
    elif mode == "check":
        check(target)
    else:
        raise SystemExit(f"unknown mode {mode!r}")
