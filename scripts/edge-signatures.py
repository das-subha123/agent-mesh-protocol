"""Ed25519 edge-case agreement check (Python side).

Usage:
    python scripts/edge-signatures.py check <cases.json>

The interop harness only ever exchanges honestly-produced signatures, so it
cannot detect a case where the two implementations disagree about whether a
*malformed* signature is valid. They use different libraries — @noble/ed25519 in
TypeScript, OpenSSL via ``cryptography`` here — and those libraries make
different choices at the edges (RFC 8032 versus ZIP-215 validation rules).

A divergence would be a real security problem, not a cosmetic one: a delegation
would be honoured by one verifier and refused by another, so the same credential
would mean different things depending on which language the service was written
in.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python" / "src"))

from add_mesh.core import verify_signature  # noqa: E402


def check(path: Path) -> int:
    doc = json.loads(path.read_text(encoding="utf-8"))
    message = bytes.fromhex(doc["messageHex"])

    divergent = []
    for case in doc["cases"]:
        python_result = verify_signature(
            bytes.fromhex(case["signature"]), message, bytes.fromhex(case["publicKey"])
        )
        if python_result != case["typescript"]:
            divergent.append((case["name"], case["typescript"], python_result))

    if divergent:
        print("Ed25519 edge cases DIVERGE between implementations:")
        for name, ts, py in divergent:
            print(
                f"  {name}: TypeScript={'ACCEPT' if ts else 'reject'} "
                f"Python={'ACCEPT' if py else 'reject'}"
            )
        return 1

    print(f"python: {len(doc['cases'])} Ed25519 edge cases - both implementations agree")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] != "check":
        raise SystemExit("usage: python scripts/edge-signatures.py check <cases.json>")
    raise SystemExit(check(Path(sys.argv[2])))
