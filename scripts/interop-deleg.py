"""Cross-language interop harness for ADD-DELEG (Python side).

Usage:
    python scripts/interop-deleg.py emit  <out.json> [count]
    python scripts/interop-deleg.py check <in.json>

`check` verifies chains and invocations minted by the *other* implementation,
re-encodes each token, and re-signs each link with the producer's key — so a
pass means the two implementations agree on the exact bytes, not merely that
each accepts the other's output.
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python" / "src"))

from agentmesh.core import (  # noqa: E402
    create_signer,
    envelope_digest,
    key_pair_from_secret_key,
)
from agentmesh.delegation import (  # noqa: E402
    InMemoryConsumptionLedger,
    InMemoryNonceStore,
    arguments_digest,
    budget,
    encode_token,
    issue_delegation,
    issue_invocation,
    max_invocations,
    verify_chain,
    verify_invocation,
)

# A narrowing ladder: each level must be permitted by the one above it.
LADDER = [
    (["*"], "*"),
    (["svc/*"], "https://ex.test/a/*"),
    (["svc/read"], "https://ex.test/a/b/*"),
    (["svc/read"], "https://ex.test/a/b/c"),
]
TARGET_RESOURCE = "https://ex.test/a/b/c"
TARGET_COMMAND = "svc/read"
BASE = 1750000000


def identity(label: str):
    key_pair = key_pair_from_secret_key(hashlib.sha256(f"add-interop/{label}".encode()).digest())
    return create_signer(key_pair), key_pair


def emit(path: Path, count: int) -> None:
    rng = random.Random(20260725)
    cases = []

    for index in range(count):
        depth = rng.randint(1, len(LADDER))
        signers = [identity(f"{index}/agent/{i}")[0] for i in range(depth + 1)]
        service, _ = identity(f"{index}/service")

        chain: list[dict[str, Any]] = []
        for level in range(depth):
            can, on = LADDER[level]
            caveats: list[dict[str, Any]] = []
            if rng.random() < 0.5:
                caveats.append(budget("USD", rng.randint(100, 100000)))
            if rng.random() < 0.4:
                caveats.append(max_invocations(rng.randint(1, 50)))

            chain.append(
                issue_delegation(
                    signers[level],
                    aud=signers[level + 1].did,
                    can=list(can),
                    on=on,
                    iat=BASE + level,
                    exp=BASE + 3600 - level * 10,
                    nonce=None if rng.random() < 0.8 else None,
                    caveats=caveats or None,
                )
            )

        holder = signers[depth]
        args = {"n": index, "note": "cafe € \U0001f600", "nested": [1, None, True]}
        invocation = issue_invocation(
            holder,
            aud=service.did,
            cmd=TARGET_COMMAND,
            on=TARGET_RESOURCE,
            prf=envelope_digest(chain[-1]),
            args=args,
            iat=BASE + 100,
            ttl_seconds=60,
        )

        grant = verify_chain(
            chain,
            trusted_roots=[chain[0]["iss"]],
            now=BASE + 110,
            ledger=InMemoryConsumptionLedger(),
        )

        cases.append(
            {
                "index": index,
                "secretKeysHex": [s.key_pair.secret_key.hex() for s in signers],
                "serviceDid": service.did,
                "chain": chain,
                "invocation": invocation,
                "arguments": args,
                "argumentsDigest": arguments_digest(args),
                "chainToken": encode_token(chain),
                "invocationToken": encode_token(invocation),
                "grant": {
                    "chainId": grant.chain_id,
                    "proof": grant.proof,
                    "subject": grant.subject,
                    "holder": grant.holder,
                    "can": grant.can,
                    "on": grant.on,
                    "nbf": grant.nbf,
                    "exp": grant.exp,
                    "caveats": grant.caveats,
                    "limits": {
                        "budgets": grant.limits.budgets,
                        "maxInvocations": grant.limits.max_invocations,
                    },
                },
            }
        )

    path.write_text(
        json.dumps({"producer": "python", "cases": cases}, ensure_ascii=False), encoding="utf-8"
    )
    print(f"python: emitted {len(cases)} delegation cases -> {path.name}")


def check(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))

    for case in doc["cases"]:
        index = case["index"]
        chain = case["chain"]

        grant = verify_chain(
            chain,
            trusted_roots=[chain[0]["iss"]],
            now=BASE + 110,
            ledger=InMemoryConsumptionLedger(),
        )
        expected = case["grant"]

        assert grant.chain_id == expected["chainId"], f"case {index}: chainId"
        assert grant.proof == expected["proof"], f"case {index}: proof"
        assert grant.subject == expected["subject"], f"case {index}: subject"
        assert grant.holder == expected["holder"], f"case {index}: holder"
        assert grant.can == expected["can"], f"case {index}: can"
        assert grant.on == expected["on"], f"case {index}: on"
        assert grant.nbf == expected["nbf"], f"case {index}: nbf"
        assert grant.exp == expected["exp"], f"case {index}: exp"
        assert grant.caveats == expected["caveats"], f"case {index}: caveats"
        assert grant.limits.budgets == expected["limits"]["budgets"], f"case {index}: budgets"
        assert grant.limits.max_invocations == expected["limits"]["maxInvocations"], (
            f"case {index}: maxInvocations"
        )

        # Token serialization must be byte-identical across implementations.
        assert encode_token(chain) == case["chainToken"], f"case {index}: chain token differs"
        assert encode_token(case["invocation"]) == case["invocationToken"], (
            f"case {index}: invocation token differs"
        )
        assert arguments_digest(case["arguments"]) == case["argumentsDigest"], (
            f"case {index}: argument digest differs"
        )

        # The invocation the other implementation signed must verify here,
        # including its proof-of-possession binding to the chain holder.
        result = verify_invocation(
            case["invocation"],
            chain,
            self_did=case["serviceDid"],
            trusted_roots=[chain[0]["iss"]],
            now=BASE + 110,
            args=case["arguments"],
            nonce_store=InMemoryNonceStore(),
            ledger=InMemoryConsumptionLedger(),
        )
        assert result.holder == expected["holder"], f"case {index}: invocation holder"

        # Re-signing each link with the producer's key must reproduce it exactly.
        for level, link in enumerate(chain):
            signer = create_signer(
                key_pair_from_secret_key(bytes.fromhex(case["secretKeysHex"][level]))
            )
            payload = link["payload"]
            resigned = issue_delegation(
                signer,
                aud=payload["aud"],
                can=payload["can"],
                on=payload["on"],
                exp=payload["exp"],
                iat=link["iat"],
                caveats=payload.get("caveats"),
                omit_nonce="nonce" not in payload,
                nonce=payload.get("nonce"),
            )
            assert resigned == link, f"case {index}: re-signed chain[{level}] differs"

    print(f"python: verified {len(doc['cases'])} delegation cases from {doc['producer']} - all identical")


if __name__ == "__main__":
    mode = sys.argv[1]
    target = Path(sys.argv[2])
    if mode == "emit":
        emit(target, int(sys.argv[3]) if len(sys.argv) > 3 else 60)
    elif mode == "check":
        check(target)
    else:
        raise SystemExit(f"unknown mode {mode!r}")
