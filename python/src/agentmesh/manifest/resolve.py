"""Manifest resolution: well-known URIs and DNS TXT records (ADD-DISCO-00 §3).

Fetching is injected rather than performed directly. That keeps this package
network-free by default — tests are hermetic, and a caller running inside a
private network can supply a fetcher with its own SSRF protections (§8.3)
instead of inheriting whatever this library would have done.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse

from agentmesh.core import AddError

from .manifest import (
    WELL_KNOWN_PATH,
    ManifestOrigin,
    ManifestOriginVia,
    ResolvedManifest,
    normalize_domain,
    verify_manifest,
)


def well_known_manifest_url(domain: str) -> str:
    """The well-known manifest URI for a domain (§3.1)."""
    return f"https://{normalize_domain(domain)}{WELL_KNOWN_PATH}"


def add_dns_name(domain: str) -> str:
    """The DNS name carrying a domain's ADD record (§3.2)."""
    return f"_add.{normalize_domain(domain)}"


@dataclass(frozen=True)
class AddDnsRecord:
    #: DID of the agent serving this domain.
    did: str
    #: Manifest URL. ``None`` means the well-known URI.
    manifest: str | None = None
    v: str = "ADD1"

    def as_dict(self) -> dict[str, str]:
        record = {"v": self.v, "did": self.did}
        if self.manifest is not None:
            record["manifest"] = self.manifest
        return record


def parse_add_dns_record(text: object) -> AddDnsRecord:
    """Parse an ADD DNS TXT record (§3.2).

    Unrecognized keys are ignored rather than rejected. This is the one place
    ADD is deliberately not fail-closed: a TXT record carries no authority. It
    is a pointer, every security decision is made after fetching and verifying
    the manifest it points to, and an unknown key here can grant nothing.
    """
    if not isinstance(text, str) or not text:
        raise AddError("DNS_RECORD_MALFORMED", "TXT record must be a non-empty string")

    fields: dict[str, str] = {}
    for part in text.split(";"):
        trimmed = part.strip()
        if not trimmed:
            continue
        if "=" not in trimmed:
            raise AddError(
                "DNS_RECORD_MALFORMED", f"TXT record field {trimmed!r} is not key=value"
            )
        key, _, value = trimmed.partition("=")
        key = key.strip()
        if not key:
            raise AddError("DNS_RECORD_MALFORMED", "TXT record contains an empty key")
        # First occurrence wins, so a trailing duplicate cannot override.
        fields.setdefault(key, value.strip())

    version = fields.get("v")
    if version != "ADD1":
        raise AddError(
            "DNS_RECORD_MALFORMED",
            f"TXT record version must be ADD1, got {version or ''!r}",
            v=version,
        )

    did = fields.get("did")
    if not did:
        raise AddError("DNS_RECORD_MALFORMED", 'TXT record must carry a "did" field')

    manifest = fields.get("manifest")
    if manifest is not None:
        parsed = urlparse(manifest)
        if not parsed.netloc:
            raise AddError(
                "DNS_RECORD_MALFORMED", '"manifest" is not an absolute URL', manifest=manifest
            )
        if parsed.scheme != "https":
            raise AddError("DNS_RECORD_MALFORMED", '"manifest" must use https:', manifest=manifest)

    return AddDnsRecord(did=did, manifest=manifest)


def format_add_dns_record(record: AddDnsRecord) -> str:
    """Serialize an ADD DNS TXT record."""
    parts = [f"v={record.v}", f"did={record.did}"]
    if record.manifest is not None:
        parts.append(f"manifest={record.manifest}")
    return "; ".join(parts)


@dataclass(frozen=True)
class FetchedDocument:
    #: URL the response actually came from, after any redirects.
    final_url: str
    body: str


#: Retrieves a manifest document. Supplied by the caller.
ManifestFetcher = Callable[[str], FetchedDocument]


def origin_from_url(final_url: str, via: ManifestOriginVia) -> ManifestOrigin:
    """Derive the origin from the URL a manifest was actually served from.

    The *final* URL matters, not the requested one: a manifest fetched from
    ``b.example`` after a redirect from ``a.example`` is a manifest from
    ``b.example`` (§3.1).
    """
    parsed = urlparse(final_url)
    if not parsed.netloc:
        raise AddError("MANIFEST_MALFORMED", f"not an absolute URL: {final_url}")
    return ManifestOrigin(
        domain=normalize_domain(parsed.hostname or ""),
        https=parsed.scheme == "https",
        via=via,
    )


def _parse_document(body: str) -> Any:
    try:
        return json.loads(body)
    except ValueError as cause:
        raise AddError(
            "MANIFEST_MALFORMED", "manifest document is not valid JSON", cause=str(cause)
        ) from cause


def resolve_manifest_from_domain(
    domain: str, *, fetcher: ManifestFetcher, **verify_options: Any
) -> ResolvedManifest:
    """Resolve and verify the manifest published by a domain via §3.1.

    The origin is derived from where the document was actually served, so the
    caller cannot accidentally assert domain control it did not observe.
    """
    document = fetcher(well_known_manifest_url(domain))
    origin = origin_from_url(document.final_url, "well-known")
    return verify_manifest(_parse_document(document.body), origin=origin, **verify_options)


def resolve_manifest_from_dns_record(
    domain: str, txt: str, *, fetcher: ManifestFetcher, **verify_options: Any
) -> ResolvedManifest:
    """Resolve a manifest via a DNS TXT record (§3.2).

    The record's ``did`` is checked against the resolved manifest's ``subject``,
    without which a domain could point at a manifest it does not control.
    """
    record = parse_add_dns_record(txt)
    url = record.manifest or well_known_manifest_url(domain)
    document = fetcher(url)

    # The binding comes from the record's publication under `domain`, which the
    # caller established by querying DNS; the manifest may be hosted elsewhere.
    origin = ManifestOrigin(
        domain=normalize_domain(domain),
        https=origin_from_url(document.final_url, "dns").https,
        via="dns",
    )

    resolved = verify_manifest(_parse_document(document.body), origin=origin, **verify_options)

    if resolved.subject != record.did:
        raise AddError(
            "MANIFEST_SUBJECT_MISMATCH",
            f"DNS record names {record.did} but the manifest describes {resolved.subject}",
            expected=record.did,
            actual=resolved.subject,
        )
    return resolved


__all__ = [
    "AddDnsRecord",
    "FetchedDocument",
    "ManifestFetcher",
    "add_dns_name",
    "format_add_dns_record",
    "origin_from_url",
    "parse_add_dns_record",
    "resolve_manifest_from_dns_record",
    "resolve_manifest_from_domain",
    "well_known_manifest_url",
]
