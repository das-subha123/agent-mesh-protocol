"""Cross-language interop harness for ADD-DISCO (Python side).

Usage:
    python scripts/interop-disco.py emit  <out.json> [count]
    python scripts/interop-disco.py check <in.json>

`check` verifies manifests minted by the *other* implementation, compares the
resolved view field by field, re-signs each manifest with the producer's key to
prove byte-level agreement, and confirms both registries answer the same
queries with the same subjects.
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
from agentmesh.manifest import (  # noqa: E402
    InMemoryManifestRegistry,
    ManifestOrigin,
    issue_manifest,
    verify_manifest,
)

BASE = 1750000000

ABILITIES = ["invoice/read", "invoice/*", "pdf/parse", "ping/send", "*"]
RESOURCES = ["*", "https://ex.test/a/*", "https://ex.test/a/b/c", "https://ex.test/docs/*"]
PROTOCOLS = ["a2a", "mcp", "http"]
NAMES = ["Acme Agent", "cafe € agent", "\U0001f600 bot", "Agent with \"quotes\""]

QUERIES = [
    {"ability": "invoice/read", "resource": None},
    {"ability": "pdf/parse", "resource": "https://ex.test/docs/1"},
    {"ability": "ping/send", "resource": "https://ex.test/a/b/c"},
    {"ability": "invoice/delete", "resource": None},
]


def identity(label: str):
    return create_signer(key_pair_from_secret_key(hashlib.sha256(f"add-disco-interop/{label}".encode()).digest()))


def emit(path: Path, count: int) -> None:
    rng = random.Random(20260725)
    cases = []
    registry = InMemoryManifestRegistry()

    for index in range(count):
        signer = identity(f"{index}")
        endpoint_count = rng.randint(1, 3)
        endpoints = []
        for i in range(endpoint_count):
            endpoint: dict[str, Any] = {
                "id": f"ep-{i}",
                "protocol": rng.choice(PROTOCOLS),
                "url": f"https://svc{index}.test/e{i}",
            }
            if rng.random() < 0.5:
                endpoint["transport"] = "streamable-http"
            endpoints.append(endpoint)

        capabilities = []
        for i in range(rng.randint(1, 3)):
            capability: dict[str, Any] = {
                "ability": rng.choice(ABILITIES),
                "on": rng.choice(RESOURCES),
                "endpoint": f"ep-{rng.randint(0, endpoint_count - 1)}",
            }
            if rng.random() < 0.5:
                capability["tool"] = f"tool_{i}"
            if rng.random() < 0.5:
                capability["description"] = "Does € things \U0001f600"
            if rng.random() < 0.5:
                capability["pricing"] = {
                    "currency": rng.choice(["USD", "EUR"]),
                    "amountMinor": rng.randint(0, 10000),
                    "unit": rng.choice(["call", "token", "second", "byte"]),
                }
            capabilities.append(capability)

        options: dict[str, Any] = {
            "name": rng.choice(NAMES),
            "endpoints": endpoints,
            "capabilities": capabilities,
            "iat": BASE + index,
            "exp": BASE + 86400,
        }
        if rng.random() < 0.6:
            options["domains"] = [f"svc{index}.test", f"www.svc{index}.test"]
        if rng.random() < 0.5:
            options["description"] = "A service that does € things"
        if rng.random() < 0.5:
            options["delegation"] = {
                "required": True,
                "roots": [identity(f"root-{index}").did],
                "invocationRequired": rng.random() < 0.5,
            }
        if rng.random() < 0.3:
            options["meta"] = {"region": "eu", "tier": rng.randint(1, 3)}

        manifest = issue_manifest(signer, **options)
        origin = ManifestOrigin(domain=f"svc{index}.test", https=True, via="well-known")
        resolved = verify_manifest(manifest, origin=origin, now=BASE + 200)
        registry.publish(manifest, origin=origin, now=BASE + 200)

        cases.append(
            {
                "index": index,
                "secretKeyHex": signer.key_pair.secret_key.hex(),
                "manifest": manifest,
                "origin": {"domain": origin.domain, "https": origin.https, "via": origin.via},
                "digest": envelope_digest(manifest),
                "resolved": {
                    "subject": resolved.subject,
                    "verifiedDomains": resolved.verified_domains,
                    "unverifiedDomains": resolved.unverified_domains,
                    "nbf": resolved.nbf,
                    "exp": resolved.exp,
                    "issuedAt": resolved.issued_at,
                    "delegation": resolved.delegation,
                    "endpointIds": [e["id"] for e in resolved.endpoints],
                    "abilities": [c["ability"] for c in resolved.capabilities],
                },
            }
        )

    queries = [
        {
            "query": q,
            "subjects": [
                m.subject
                for m in registry.find(ability=q["ability"], resource=q["resource"], now=BASE + 200)
            ],
        }
        for q in QUERIES
    ]

    path.write_text(
        json.dumps({"producer": "python", "cases": cases, "queries": queries}, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"python: emitted {len(cases)} manifests -> {path.name}")


def check(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))
    registry = InMemoryManifestRegistry()

    for case in doc["cases"]:
        index = case["index"]
        raw_origin = case["origin"]
        origin = ManifestOrigin(
            domain=raw_origin["domain"], https=raw_origin["https"], via=raw_origin["via"]
        )

        resolved = verify_manifest(case["manifest"], origin=origin, now=BASE + 200)
        expected = case["resolved"]

        assert resolved.subject == expected["subject"], f"case {index}: subject"
        assert resolved.verified_domains == expected["verifiedDomains"], f"case {index}: verified"
        assert resolved.unverified_domains == expected["unverifiedDomains"], f"case {index}: unverified"
        assert resolved.nbf == expected["nbf"], f"case {index}: nbf"
        assert resolved.exp == expected["exp"], f"case {index}: exp"
        assert resolved.issued_at == expected["issuedAt"], f"case {index}: issuedAt"
        assert resolved.delegation == expected["delegation"], f"case {index}: delegation"
        assert [e["id"] for e in resolved.endpoints] == expected["endpointIds"], f"case {index}: endpoints"
        assert [c["ability"] for c in resolved.capabilities] == expected["abilities"], (
            f"case {index}: abilities"
        )
        assert envelope_digest(case["manifest"]) == case["digest"], f"case {index}: digest"

        # Re-signing with the producer's key must reproduce it exactly.
        signer = create_signer(key_pair_from_secret_key(bytes.fromhex(case["secretKeyHex"])))
        payload = case["manifest"]["payload"]
        resigned = issue_manifest(
            signer,
            name=payload["name"],
            endpoints=payload["endpoints"],
            capabilities=payload["capabilities"],
            description=payload.get("description"),
            domains=payload.get("domains"),
            delegation=payload.get("delegation"),
            meta=payload.get("meta"),
            nbf=payload.get("nbf"),
            exp=payload["exp"],
            iat=case["manifest"]["iat"],
        )
        assert resigned == case["manifest"], f"case {index}: re-signed manifest differs"

        registry.publish(case["manifest"], origin=origin, now=BASE + 200)

    for entry in doc["queries"]:
        query = entry["query"]
        subjects = [
            m.subject
            for m in registry.find(
                ability=query["ability"], resource=query["resource"], now=BASE + 200
            )
        ]
        assert subjects == entry["subjects"], f"registry query {query} disagrees"

    print(
        f"python: verified {len(doc['cases'])} manifests and "
        f"{len(doc['queries'])} registry queries from {doc['producer']} - all identical"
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
