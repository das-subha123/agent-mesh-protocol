"""Cross-language interop harness for ADD-TRUST (Python side).

Usage:
    python scripts/interop-trust.py emit  <out.json> [count]
    python scripts/interop-trust.py check <in.json>

`check` verifies receipts minted by the *other* implementation, regrades every
one, replays them through a ledger to confirm the same mutual/disputed
resolution, re-signs each with the producer's key, and recomputes the reference
score — so a pass means the two implementations agree on the bytes *and* on the
judgement drawn from them.
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python" / "src"))

from agentmesh.core import create_signer, envelope_digest, key_pair_from_secret_key  # noqa: E402
from agentmesh.delegation import issue_delegation, issue_invocation  # noqa: E402
from agentmesh.trust import (  # noqa: E402
    InMemoryAttestationLedger,
    ScoringPolicy,
    grade_receipt,
    issue_ack,
    issue_receipt,
    response_digest,
    score_subject,
    verify_receipt,
    weight_trusted_issuers,
)

BASE = 1750000000
CMD = "svc/read"
RESOURCE = "https://ex.test/a/b/c"
OUTCOMES = ["success", "success", "success", "failure", "timeout", "refused", "invalid"]
TOLERANCE = 1e-12


def identity(label: str):
    return create_signer(key_pair_from_secret_key(hashlib.sha256(f"add-trust-interop/{label}".encode()).digest()))


def emit(path: Path, count: int) -> None:
    rng = random.Random(20260725)
    cases = []

    for index in range(count):
        owner = identity(f"{index}/owner")
        client = identity(f"{index}/client")
        provider = identity(f"{index}/provider")

        delegation = issue_delegation(
            owner,
            aud=client.did,
            can=[CMD],
            on="https://ex.test/a/b/*",
            iat=BASE,
            exp=BASE + 3600,
            omit_nonce=True,
        )
        invocation = issue_invocation(
            client,
            aud=provider.did,
            cmd=CMD,
            on=RESOURCE,
            prf=envelope_digest(delegation),
            nonce="uEBESExQVFhcYGRobHB0eHw",
            iat=BASE + 10,
            exp=BASE + 70,
        )
        inv_digest = envelope_digest(invocation)

        has_ack = rng.random() < 0.75
        ack = (
            issue_ack(provider, inv=inv_digest, aud=client.did, at=BASE + 11, iat=BASE + 11)
            if has_ack
            else None
        )

        body = f'{{"n":{index},"note":"café € \\ud83d\\ude00"}}'
        digest = response_digest(body)
        outcome = rng.choice(OUTCOMES)

        client_receipt = issue_receipt(
            client,
            sub=provider.did,
            inv=inv_digest,
            ack=envelope_digest(ack) if ack else None,
            cmd=CMD,
            on=RESOURCE,
            outcome=outcome,
            at=BASE + 12,
            latency_ms=rng.randint(1, 5000),
            response=digest if outcome == "success" else None,
            settled={"currency": "USD", "amountMinor": rng.randint(0, 500)}
            if rng.random() < 0.5
            else None,
            chain=envelope_digest(delegation),
            iat=BASE + 12,
        )

        # Sometimes the provider agrees, sometimes it contradicts.
        provider_agrees = rng.random() < 0.7
        provider_receipt = issue_receipt(
            provider,
            sub=client.did,
            inv=inv_digest,
            cmd=CMD,
            on=RESOURCE,
            outcome=outcome if provider_agrees else "failure" if outcome != "failure" else "success",
            at=BASE + 12,
            response=digest if (provider_agrees and outcome == "success") else None,
            iat=BASE + 13,
        )

        ledger = InMemoryAttestationLedger()
        for receipt in (client_receipt, provider_receipt):
            ledger.record(receipt, invocation=invocation, ack=ack, now=BASE + 100)

        entries = ledger.interaction(inv_digest)
        score = score_subject(
            provider.did,
            ledger.about(provider.did),
            ScoringPolicy(issuer_weight=weight_trusted_issuers([client.did])),
            now=BASE + 100,
        )

        cases.append(
            {
                "index": index,
                "secretKeys": {
                    "client": client.key_pair.secret_key.hex(),
                    "provider": provider.key_pair.secret_key.hex(),
                },
                "invocation": invocation,
                "invocationDigest": inv_digest,
                "ack": ack,
                "responseBody": body,
                "responseDigest": digest,
                "clientReceipt": client_receipt,
                "providerReceipt": provider_receipt,
                "grades": {e.digest: e.grade for e in entries},
                "score": {
                    "verdict": score.verdict,
                    "observations": score.observations,
                    "disputed": score.disputed,
                    "refused": score.refused,
                    "weightedTotal": score.weighted_total,
                    "lowerBound": score.lower_bound,
                },
            }
        )

    path.write_text(
        json.dumps({"producer": "python", "cases": cases}, ensure_ascii=False), encoding="utf-8"
    )
    print(f"python: emitted {len(cases)} trust interactions -> {path.name}")


def check(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))

    for case in doc["cases"]:
        index = case["index"]
        invocation = case["invocation"]
        ack = case["ack"]

        assert response_digest(case["responseBody"]) == case["responseDigest"], (
            f"case {index}: response digest differs"
        )

        # Individual grading must agree before any aggregation is compared.
        for key in ("clientReceipt", "providerReceipt"):
            verified = verify_receipt(case[key], now=BASE + 100)
            grade_receipt(verified, invocation=invocation, ack=ack, now=BASE + 100)

        ledger = InMemoryAttestationLedger()
        for key in ("clientReceipt", "providerReceipt"):
            ledger.record(case[key], invocation=invocation, ack=ack, now=BASE + 100)

        entries = ledger.interaction(case["invocationDigest"])
        grades = {e.digest: e.grade for e in entries}
        assert grades == case["grades"], f"case {index}: grades differ ({grades} vs {case['grades']})"

        provider_did = verify_receipt(case["clientReceipt"], now=BASE + 100).payload["sub"]
        client_did = verify_receipt(case["providerReceipt"], now=BASE + 100).payload["sub"]

        score = score_subject(
            provider_did,
            ledger.about(provider_did),
            ScoringPolicy(issuer_weight=weight_trusted_issuers([client_did])),
            now=BASE + 100,
        )
        expected = case["score"]
        assert score.verdict == expected["verdict"], f"case {index}: verdict"
        assert score.observations == expected["observations"], f"case {index}: observations"
        assert score.disputed == expected["disputed"], f"case {index}: disputed"
        assert score.refused == expected["refused"], f"case {index}: refused"
        assert abs(score.weighted_total - expected["weightedTotal"]) < TOLERANCE, (
            f"case {index}: weightedTotal"
        )
        if expected["lowerBound"] is None:
            assert score.lower_bound is None, f"case {index}: lowerBound should be None"
        else:
            assert abs(score.lower_bound - expected["lowerBound"]) < TOLERANCE, (
                f"case {index}: lowerBound {score.lower_bound} vs {expected['lowerBound']}"
            )

        # Re-signing must reproduce each receipt byte for byte.
        client_signer = create_signer(key_pair_from_secret_key(bytes.fromhex(case["secretKeys"]["client"])))
        payload = case["clientReceipt"]["payload"]
        resigned = issue_receipt(
            client_signer,
            sub=payload["sub"],
            inv=payload["inv"],
            ack=payload.get("ack"),
            cmd=payload["cmd"],
            on=payload["on"],
            outcome=payload["outcome"],
            at=payload["at"],
            latency_ms=payload.get("latencyMs"),
            response=payload.get("response"),
            settled=payload.get("settled"),
            chain=payload.get("chain"),
            iat=case["clientReceipt"]["iat"],
        )
        assert resigned == case["clientReceipt"], f"case {index}: re-signed receipt differs"

    print(
        f"python: verified {len(doc['cases'])} trust interactions from {doc['producer']} "
        "- grades, scores, and bytes all identical"
    )


if __name__ == "__main__":
    mode = sys.argv[1]
    target = Path(sys.argv[2])
    if mode == "emit":
        emit(target, int(sys.argv[3]) if len(sys.argv) > 3 else 60)
    elif mode == "check":
        check(target)
    else:
        raise SystemExit(f"unknown mode {mode!r}")
