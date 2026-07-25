"""ADD-DISCO-00 conformance suite for the Python implementation.

Vector-driven assertions run against ``test-vectors/disco/``, shared with the
TypeScript implementation. Resolution behavior — redirects changing the origin,
DNS subject checks — is exercised with a stub fetcher, so the suite stays
hermetic and never touches the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentmesh.core import AddError, create_signer, key_pair_from_secret_key
from agentmesh.manifest import (
    AddDnsRecord,
    FetchedDocument,
    InMemoryManifestRegistry,
    ManifestOrigin,
    add_dns_name,
    format_add_dns_record,
    issue_manifest,
    origin_from_url,
    origin_verifies_domain,
    parse_add_dns_record,
    require_manifest,
    resolve_manifest_from_dns_record,
    resolve_manifest_from_domain,
    verify_manifest,
    well_known_manifest_url,
)

VECTOR_DIR = Path(__file__).resolve().parents[2] / "test-vectors" / "disco"
BASE = 1750000000


def load(name: str) -> dict[str, Any]:
    return json.loads((VECTOR_DIR / name).read_text(encoding="utf-8"))


def ids(vectors: list[dict[str, Any]]) -> list[str]:
    return [v.get("name") or v.get("domain", "?") for v in vectors]


def as_origin(raw: dict[str, Any] | None) -> ManifestOrigin | None:
    if raw is None:
        return None
    return ManifestOrigin(domain=raw["domain"], https=raw["https"], via=raw["via"])


# ---------------------------------------------------------------------------
# §4 domain binding
# ---------------------------------------------------------------------------
DOMAIN_BINDING = load("domain-binding.json")
MANIFESTS = load("manifest.json")
FULL_MANIFEST = MANIFESTS["vectors"][0]["manifest"]


@pytest.mark.parametrize(
    "vector", DOMAIN_BINDING["vectors"], ids=ids(DOMAIN_BINDING["vectors"])
)
def test_domain_binding(vector: dict[str, Any]) -> None:
    assert origin_verifies_domain(as_origin(vector["origin"]), vector["domain"]) is vector["verified"]


@pytest.mark.parametrize(
    "vector", DOMAIN_BINDING["partition"], ids=ids(DOMAIN_BINDING["partition"])
)
def test_domain_partition(vector: dict[str, Any]) -> None:
    resolved = verify_manifest(
        FULL_MANIFEST, origin=as_origin(vector["origin"]), now=BASE + 10
    )
    assert resolved.verified_domains == vector["verifiedDomains"]
    assert resolved.unverified_domains == vector["unverifiedDomains"]


# ---------------------------------------------------------------------------
# §5 manifest verification
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("vector", MANIFESTS["vectors"], ids=ids(MANIFESTS["vectors"]))
def test_manifest_resolution(vector: dict[str, Any]) -> None:
    resolved = verify_manifest(
        vector["manifest"], origin=as_origin(vector["origin"]), now=vector["now"]
    )
    expected = vector["expected"]

    assert resolved.subject == expected["subject"]
    assert [e["id"] for e in resolved.endpoints] == expected["endpointIds"]
    assert [c["ability"] for c in resolved.capabilities] == expected["abilities"]
    assert resolved.verified_domains == expected["verifiedDomains"]
    assert resolved.unverified_domains == expected["unverifiedDomains"]
    assert resolved.nbf == expected["nbf"]
    assert resolved.exp == expected["exp"]
    assert resolved.issued_at == expected["issuedAt"]
    assert resolved.delegation == expected["delegation"]


INVALID = load("manifest-invalid.json")


@pytest.mark.parametrize("vector", INVALID["vectors"], ids=ids(INVALID["vectors"]))
def test_manifest_verification_rejects_invalid(vector: dict[str, Any]) -> None:
    options: dict[str, Any] = {"now": INVALID["verifyAtUnixSeconds"]}
    if "origin" in vector:
        options["origin"] = as_origin(vector["origin"])
    if "requireDomain" in vector:
        options["require_domain"] = vector["requireDomain"]

    with pytest.raises(AddError) as excinfo:
        verify_manifest(vector["manifest"], **options)
    assert excinfo.value.code == vector["expectedError"]


# ---------------------------------------------------------------------------
# §3 resolution
# ---------------------------------------------------------------------------
RESOLUTION = load("resolution.json")


@pytest.mark.parametrize("vector", RESOLUTION["wellKnown"], ids=ids(RESOLUTION["wellKnown"]))
def test_well_known_url(vector: dict[str, Any]) -> None:
    assert well_known_manifest_url(vector["domain"]) == vector["url"]


@pytest.mark.parametrize("vector", RESOLUTION["vectors"], ids=ids(RESOLUTION["vectors"]))
def test_dns_record_parsing(vector: dict[str, Any]) -> None:
    assert parse_add_dns_record(vector["txt"]).as_dict() == vector["expected"]


@pytest.mark.parametrize("vector", RESOLUTION["invalid"], ids=ids(RESOLUTION["invalid"]))
def test_dns_record_rejects_invalid(vector: dict[str, Any]) -> None:
    with pytest.raises(AddError) as excinfo:
        parse_add_dns_record(vector["txt"])
    assert excinfo.value.code == vector["expectedError"]


def test_dns_record_round_trip() -> None:
    record = AddDnsRecord(did="did:key:z6MkExample", manifest="https://a.test/m.json")
    assert parse_add_dns_record(format_add_dns_record(record)) == record


def test_add_dns_name() -> None:
    assert add_dns_name("ACME.test.") == "_add.acme.test"


def test_origin_from_final_url() -> None:
    assert origin_from_url("https://b.example/x", "well-known") == ManifestOrigin(
        domain="b.example", https=True, via="well-known"
    )
    assert origin_from_url("http://b.example/x", "well-known").https is False


# ---------------------------------------------------------------------------
# §3 resolution with a stub fetcher
# ---------------------------------------------------------------------------
IDENTITIES = MANIFESTS["identities"]


def fetcher_returning(body: Any, final_url: str):
    def fetch(_url: str) -> FetchedDocument:
        return FetchedDocument(final_url=final_url, body=json.dumps(body))

    return fetch


def test_resolves_manifest_from_its_own_domain() -> None:
    resolved = resolve_manifest_from_domain(
        "acme.test",
        fetcher=fetcher_returning(FULL_MANIFEST, "https://acme.test/.well-known/agent.json"),
        now=BASE + 10,
    )
    assert resolved.verified_domains == ["acme.test"]


def test_cross_origin_redirect_changes_the_origin() -> None:
    resolved = resolve_manifest_from_domain(
        "acme.test",
        fetcher=fetcher_returning(FULL_MANIFEST, "https://mirror.example/.well-known/agent.json"),
        now=BASE + 10,
    )
    assert resolved.verified_domains == []
    assert resolved.unverified_domains == ["acme.test", "www.acme.test"]


def test_required_domain_fails_after_redirect() -> None:
    with pytest.raises(AddError) as excinfo:
        resolve_manifest_from_domain(
            "acme.test",
            fetcher=fetcher_returning(FULL_MANIFEST, "https://mirror.example/.well-known/agent.json"),
            now=BASE + 10,
            require_domain="acme.test",
        )
    assert excinfo.value.code == "MANIFEST_DOMAIN_UNVERIFIED"


def test_rejects_document_that_is_not_json() -> None:
    def fetch(_url: str) -> FetchedDocument:
        return FetchedDocument(final_url="https://acme.test/.well-known/agent.json", body="<html>")

    with pytest.raises(AddError) as excinfo:
        resolve_manifest_from_domain("acme.test", fetcher=fetch, now=BASE + 10)
    assert excinfo.value.code == "MANIFEST_MALFORMED"


def test_resolves_via_dns_record() -> None:
    resolved = resolve_manifest_from_dns_record(
        "acme.test",
        f"v=ADD1; did={IDENTITIES['acme']['did']}; manifest=https://agents.acme.test/a.json",
        fetcher=fetcher_returning(FULL_MANIFEST, "https://agents.acme.test/a.json"),
        now=BASE + 10,
    )
    # The binding comes from the record's publication under acme.test, even
    # though the document itself is hosted on another host.
    assert resolved.verified_domains == ["acme.test"]


def test_dns_record_pointing_at_a_foreign_manifest_is_rejected() -> None:
    with pytest.raises(AddError) as excinfo:
        resolve_manifest_from_dns_record(
            "acme.test",
            f"v=ADD1; did={IDENTITIES['other']['did']}",
            fetcher=fetcher_returning(FULL_MANIFEST, "https://acme.test/.well-known/agent.json"),
            now=BASE + 10,
        )
    assert excinfo.value.code == "MANIFEST_SUBJECT_MISMATCH"


# ---------------------------------------------------------------------------
# §6 registry
# ---------------------------------------------------------------------------
REGISTRY_QUERIES = load("registry.json")["vectors"]


@pytest.fixture()
def registry() -> InMemoryManifestRegistry:
    index = InMemoryManifestRegistry()
    for vector in MANIFESTS["vectors"]:
        index.publish(vector["manifest"], now=BASE + 10)
    return index


@pytest.mark.parametrize("vector", REGISTRY_QUERIES, ids=ids(REGISTRY_QUERIES))
def test_registry_queries(registry: InMemoryManifestRegistry, vector: dict[str, Any]) -> None:
    query = vector["query"]
    found = registry.find(
        ability=query["ability"], resource=query.get("resource"), now=query["now"]
    )
    assert [m.subject for m in found] == vector["expectedSubjects"]


def test_registry_refuses_unverifiable_manifest(registry: InMemoryManifestRegistry) -> None:
    with pytest.raises(AddError) as excinfo:
        registry.publish({"not": "a manifest"}, now=BASE + 10)
    assert excinfo.value.code == "ENVELOPE_MALFORMED"


def test_registry_never_returns_expired(registry: InMemoryManifestRegistry) -> None:
    assert registry.get(IDENTITIES["acme"]["did"], BASE + 200000) is None


def test_require_manifest_raises_for_unknown_subject(registry: InMemoryManifestRegistry) -> None:
    with pytest.raises(AddError) as excinfo:
        require_manifest(registry, "did:key:z6MkUnknown", BASE + 10)
    assert excinfo.value.code == "REGISTRY_NOT_FOUND"


# ---------------------------------------------------------------------------
# §6.2 monotonic replacement
# ---------------------------------------------------------------------------
ACME_SIGNER = create_signer(key_pair_from_secret_key(bytes.fromhex(IDENTITIES["acme"]["secretKeyHex"])))


def build_manifest(name: str, iat: int) -> dict[str, Any]:
    return issue_manifest(
        ACME_SIGNER,
        name=name,
        endpoints=[{"id": "a", "protocol": "a2a", "url": "https://api.acme.test/a2a"}],
        capabilities=[{"ability": "invoice/read", "on": "*", "endpoint": "a"}],
        iat=iat,
        exp=BASE + 86400,
    )


def test_registry_replaces_with_newer_manifest() -> None:
    index = InMemoryManifestRegistry()
    index.publish(build_manifest("v1", BASE), now=BASE + 10)
    index.publish(build_manifest("v2", BASE + 500), now=BASE + 510)
    assert index.get(ACME_SIGNER.did, BASE + 510).payload["name"] == "v2"


def test_registry_ignores_replayed_older_manifest() -> None:
    index = InMemoryManifestRegistry()
    older = build_manifest("v1", BASE)
    index.publish(build_manifest("v2", BASE + 500), now=BASE + 510)
    index.publish(older, now=BASE + 510)
    assert index.get(ACME_SIGNER.did, BASE + 510).payload["name"] == "v2"


def test_registry_ignores_identical_iat() -> None:
    index = InMemoryManifestRegistry()
    index.publish(build_manifest("first", BASE), now=BASE + 10)
    index.publish(build_manifest("second", BASE), now=BASE + 10)
    assert index.get(ACME_SIGNER.did, BASE + 10).payload["name"] == "first"
