"""``agentmesh.manifest`` — ADD Protocol Layer 1, Phase A.

Signed agent manifests, well-known and DNS resolution, and exact-match
registries. No embeddings, no vector index, no ML dependency: a developer can
publish ``agent.json`` and resolve it from a laptop. Semantic ranking is a
separate, optional layer over the candidate set this produces.

Specification: ``spec/add-disco-00.md``.
"""

from .manifest import (
    ENDPOINT_PROTOCOLS,
    MANIFEST_TYPE,
    PRICING_UNITS,
    WELL_KNOWN_PATH,
    ManifestOrigin,
    ManifestOriginVia,
    ResolvedManifest,
    assert_manifest_payload,
    issue_manifest,
    normalize_domain,
    origin_verifies_domain,
    verify_manifest,
)
from .registry import InMemoryManifestRegistry, ManifestRegistry, require_manifest
from .resolve import (
    AddDnsRecord,
    FetchedDocument,
    ManifestFetcher,
    add_dns_name,
    format_add_dns_record,
    origin_from_url,
    parse_add_dns_record,
    resolve_manifest_from_dns_record,
    resolve_manifest_from_domain,
    well_known_manifest_url,
)

__all__ = [
    "ENDPOINT_PROTOCOLS",
    "MANIFEST_TYPE",
    "PRICING_UNITS",
    "WELL_KNOWN_PATH",
    "AddDnsRecord",
    "FetchedDocument",
    "InMemoryManifestRegistry",
    "ManifestFetcher",
    "ManifestOrigin",
    "ManifestOriginVia",
    "ManifestRegistry",
    "ResolvedManifest",
    "add_dns_name",
    "assert_manifest_payload",
    "format_add_dns_record",
    "issue_manifest",
    "normalize_domain",
    "origin_from_url",
    "origin_verifies_domain",
    "parse_add_dns_record",
    "require_manifest",
    "resolve_manifest_from_dns_record",
    "resolve_manifest_from_domain",
    "verify_manifest",
    "well_known_manifest_url",
]
