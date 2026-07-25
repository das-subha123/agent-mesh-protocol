"""Agent manifests (ADD-DISCO-00 §2, §5).

A manifest is an ADD-CORE envelope with ``typ`` set to ``add/manifest``, so it
needs no new signature-checking code path — a manifest, a delegation, and a
receipt all verify identically.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal, Sequence
from urllib.parse import urlparse

from agentmesh.core import (
    AddError,
    Signer,
    is_did_key,
    now_seconds,
    sign_envelope,
    verify_envelope,
)
from agentmesh.delegation import assert_ability, assert_resource

#: Envelope type for a manifest.
MANIFEST_TYPE = "add/manifest"

#: Path component of the well-known manifest URI (RFC 8615).
WELL_KNOWN_PATH = "/.well-known/agent.json"

_PAYLOAD_MEMBERS = (
    "subject",
    "name",
    "description",
    "domains",
    "endpoints",
    "capabilities",
    "delegation",
    "exp",
    "nbf",
    "meta",
)
_ENDPOINT_MEMBERS = ("id", "protocol", "url", "transport")
_CAPABILITY_MEMBERS = (
    "ability",
    "on",
    "endpoint",
    "tool",
    "description",
    "input",
    "output",
    "pricing",
)
_DELEGATION_MEMBERS = ("required", "roots", "invocationRequired")
_PRICING_MEMBERS = ("currency", "amountMinor", "unit")

ENDPOINT_PROTOCOLS = ("a2a", "mcp", "http")
PRICING_UNITS = ("call", "token", "second", "byte")

_ENDPOINT_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_DOMAIN_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

_MAX_NAME = 128
_MAX_DESCRIPTION = 1024

ManifestOriginVia = Literal["well-known", "dns", "registry", "peer"]


@dataclass(frozen=True)
class ManifestOrigin:
    """Where a manifest came from.

    Required as an explicit input to verification: an API that verifies without
    being told the origin cannot implement the domain-binding rule, and would
    produce a "valid" result callers would reasonably misread as
    domain-verified (§4 rule 3).
    """

    domain: str
    https: bool
    via: ManifestOriginVia


@dataclass(frozen=True)
class ResolvedManifest:
    envelope: dict[str, Any]
    subject: str
    payload: dict[str, Any]
    endpoints: list[dict[str, Any]]
    capabilities: list[dict[str, Any]]
    delegation: dict[str, Any]
    #: Domains whose control is established by the origin (§4).
    verified_domains: list[str] = field(default_factory=list)
    #: Domains claimed but not established. Surfaced, never silently dropped.
    unverified_domains: list[str] = field(default_factory=list)
    nbf: int = 0
    exp: int = 0
    #: Envelope ``iat``, used by registries for monotonic replacement (§6.2).
    issued_at: int = 0
    origin: ManifestOrigin | None = None


def _malformed(message: str, **details: Any) -> AddError:
    return AddError("MANIFEST_MALFORMED", message, **details)


def _assert_object(value: object, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _malformed(f"{context} must be an object")
    return value


def _assert_no_extra_members(value: dict[str, Any], allowed: tuple[str, ...], context: str) -> None:
    for key in value:
        if key not in allowed:
            raise _malformed(f"{context}: unknown member {key!r}", member=key)


def _assert_text(value: object, field_name: str, maximum: int, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise _malformed(f'{context}: "{field_name}" must be a non-empty string', field=field_name)
    if len(value) > maximum:
        raise _malformed(
            f'{context}: "{field_name}" exceeds {maximum} characters',
            field=field_name,
            length=len(value),
        )
    return value


def _assert_unix_seconds(value: object, field_name: str, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 2**53 - 1:
        raise _malformed(
            f'{context}: "{field_name}" must be a non-negative safe integer', field=field_name
        )
    return value


def normalize_domain(value: str) -> str:
    """Normalize a domain for comparison: lowercase, trailing dot removed.

    Comparison is then exact, which keeps ``example.com`` from being satisfied
    by ``evil-example.com`` or ``example.com.attacker.net``.
    """
    return value.strip().lower().rstrip(".")


def _assert_domain(value: object, context: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 253:
        raise _malformed(f"{context}: domain must be a string of 1-253 characters")
    domain = normalize_domain(value)
    labels = domain.split(".")
    if not labels or not all(_DOMAIN_LABEL.match(label) for label in labels):
        raise _malformed(f"{context}: {value!r} is not a valid domain name", domain=value)
    return domain


def _assert_https_url(value: object, field_name: str, context: str) -> str:
    """Validate an endpoint URL.

    ``https:`` is mandatory because the domain binding in §4 derives entirely
    from TLS; a plaintext endpoint would carry no assurance that the party
    answering is the party the manifest names, while appearing as though it did.
    """
    if not isinstance(value, str) or not value:
        raise _malformed(f'{context}: "{field_name}" must be a non-empty string', field=field_name)
    parsed = urlparse(value)
    if not parsed.netloc:
        raise _malformed(
            f'{context}: "{field_name}" is not an absolute URL', field=field_name, url=value
        )
    if parsed.scheme != "https":
        raise _malformed(
            f'{context}: "{field_name}" must use https:, got {parsed.scheme}:',
            field=field_name,
            url=value,
        )
    if parsed.fragment:
        raise _malformed(
            f'{context}: "{field_name}" must not carry a fragment', field=field_name, url=value
        )
    return value


def _assert_endpoint(value: object, context: str) -> dict[str, Any]:
    raw = _assert_object(value, context)
    _assert_no_extra_members(raw, _ENDPOINT_MEMBERS, context)

    identifier = raw.get("id")
    if not isinstance(identifier, str) or not _ENDPOINT_ID.match(identifier):
        raise _malformed(f'{context}: "id" must match [A-Za-z0-9._-]{{1,64}}', id=str(identifier))

    protocol = raw.get("protocol")
    if protocol not in ENDPOINT_PROTOCOLS:
        raise _malformed(
            f'{context}: "protocol" must be one of {", ".join(ENDPOINT_PROTOCOLS)}',
            protocol=str(protocol),
        )

    url = _assert_https_url(raw.get("url"), "url", context)

    endpoint: dict[str, Any] = {"id": identifier, "protocol": protocol, "url": url}
    if raw.get("transport") is not None:
        endpoint["transport"] = _assert_text(raw["transport"], "transport", 64, context)
    return endpoint


def _assert_pricing(value: object, context: str) -> dict[str, Any]:
    raw = _assert_object(value, context)
    _assert_no_extra_members(raw, _PRICING_MEMBERS, context)

    currency = raw.get("currency")
    if not isinstance(currency, str) or not _CURRENCY.match(currency):
        raise _malformed(
            f'{context}: "currency" must be an ISO 4217 code matching [A-Z]{{3}}',
            currency=str(currency),
        )

    amount = raw.get("amountMinor")
    if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
        raise _malformed(
            f'{context}: "amountMinor" must be a non-negative safe integer', amountMinor=str(amount)
        )

    unit = raw.get("unit")
    if unit not in PRICING_UNITS:
        raise _malformed(
            f'{context}: "unit" must be one of {", ".join(PRICING_UNITS)}', unit=str(unit)
        )

    return {"currency": currency, "amountMinor": amount, "unit": unit}


def _assert_capability(value: object, context: str) -> dict[str, Any]:
    raw = _assert_object(value, context)
    _assert_no_extra_members(raw, _CAPABILITY_MEMBERS, context)

    # Reuses the delegation grammar unchanged, so a capability taken from a
    # manifest can be delegated for with no translation.
    ability = assert_ability(raw.get("ability"), context)
    on = assert_resource(raw.get("on"), context)

    endpoint = raw.get("endpoint")
    if not isinstance(endpoint, str) or not _ENDPOINT_ID.match(endpoint):
        raise _malformed(f'{context}: "endpoint" must reference an endpoint id', endpoint=str(endpoint))

    capability: dict[str, Any] = {"ability": ability, "on": on, "endpoint": endpoint}
    if raw.get("tool") is not None:
        capability["tool"] = _assert_text(raw["tool"], "tool", 128, context)
    if raw.get("description") is not None:
        capability["description"] = _assert_text(
            raw["description"], "description", _MAX_DESCRIPTION, context
        )
    for schema_field in ("input", "output"):
        if raw.get(schema_field) is not None:
            _assert_object(raw[schema_field], f'{context}: "{schema_field}"')
            capability[schema_field] = raw[schema_field]
    if raw.get("pricing") is not None:
        capability["pricing"] = _assert_pricing(raw["pricing"], f"{context}: pricing")
    return capability


def _assert_delegation_policy(value: object, context: str) -> dict[str, Any]:
    raw = _assert_object(value, context)
    _assert_no_extra_members(raw, _DELEGATION_MEMBERS, context)

    policy: dict[str, Any] = {}
    for flag in ("required", "invocationRequired"):
        if raw.get(flag) is not None:
            if not isinstance(raw[flag], bool):
                raise _malformed(f'{context}: "{flag}" must be a boolean', field=flag)
            policy[flag] = raw[flag]

    if raw.get("roots") is not None:
        if not isinstance(raw["roots"], list):
            raise _malformed(f'{context}: "roots" must be an array')
        for index, root in enumerate(raw["roots"]):
            if not is_did_key(root):
                raise _malformed(f"{context}: roots[{index}] must be a did:key", root=str(root))
        policy["roots"] = list(raw["roots"])

    return policy


def assert_manifest_payload(value: object, context: str = "manifest") -> dict[str, Any]:
    """Validate a manifest payload's structure (§2)."""
    raw = _assert_object(value, context)
    _assert_no_extra_members(raw, _PAYLOAD_MEMBERS, context)

    if not is_did_key(raw.get("subject")):
        raise _malformed(f'{context}: "subject" must be a did:key', subject=str(raw.get("subject")))

    payload: dict[str, Any] = {
        "subject": raw["subject"],
        "name": _assert_text(raw.get("name"), "name", _MAX_NAME, context),
    }

    if raw.get("description") is not None:
        payload["description"] = _assert_text(
            raw["description"], "description", _MAX_DESCRIPTION, context
        )

    if raw.get("domains") is not None:
        if not isinstance(raw["domains"], list):
            raise _malformed(f'{context}: "domains" must be an array')
        payload["domains"] = [
            _assert_domain(d, f"{context}: domains[{i}]") for i, d in enumerate(raw["domains"])
        ]

    endpoints_raw = raw.get("endpoints")
    if not isinstance(endpoints_raw, list) or not endpoints_raw:
        raise _malformed(f'{context}: "endpoints" must be a non-empty array')
    endpoints = [
        _assert_endpoint(e, f"{context}: endpoints[{i}]") for i, e in enumerate(endpoints_raw)
    ]

    seen: set[str] = set()
    for endpoint in endpoints:
        if endpoint["id"] in seen:
            raise AddError(
                "MANIFEST_DUPLICATE_ID",
                f"{context}: endpoint id {endpoint['id']!r} is declared more than once",
                id=endpoint["id"],
            )
        seen.add(endpoint["id"])
    payload["endpoints"] = endpoints

    capabilities_raw = raw.get("capabilities")
    if not isinstance(capabilities_raw, list) or not capabilities_raw:
        raise _malformed(f'{context}: "capabilities" must be a non-empty array')
    capabilities = [
        _assert_capability(c, f"{context}: capabilities[{i}]")
        for i, c in enumerate(capabilities_raw)
    ]
    for index, capability in enumerate(capabilities):
        if capability["endpoint"] not in seen:
            raise AddError(
                "MANIFEST_ENDPOINT_UNKNOWN",
                f"{context}: capabilities[{index}] references undeclared endpoint "
                f"{capability['endpoint']!r}",
                endpoint=capability["endpoint"],
            )
    payload["capabilities"] = capabilities

    if raw.get("delegation") is not None:
        payload["delegation"] = _assert_delegation_policy(raw["delegation"], f"{context}: delegation")

    exp = _assert_unix_seconds(raw.get("exp"), "exp", context)
    nbf = None if raw.get("nbf") is None else _assert_unix_seconds(raw["nbf"], "nbf", context)
    if nbf is not None and nbf > exp:
        raise _malformed(f'{context}: "nbf" is after "exp"', nbf=nbf, exp=exp)

    payload["exp"] = exp
    if nbf is not None:
        payload["nbf"] = nbf

    if raw.get("meta") is not None:
        _assert_object(raw["meta"], f'{context}: "meta"')
        payload["meta"] = raw["meta"]

    # Preserve the declared member order so canonicalization is unaffected;
    # JCS sorts keys anyway, but a stable dict keeps diffs readable.
    return {key: payload[key] for key in _PAYLOAD_MEMBERS if key in payload}


def issue_manifest(
    signer: Signer,
    *,
    name: str,
    endpoints: Sequence[dict[str, Any]],
    capabilities: Sequence[dict[str, Any]],
    description: str | None = None,
    domains: Sequence[str] | None = None,
    delegation: dict[str, Any] | None = None,
    exp: int | None = None,
    ttl_seconds: int | None = None,
    nbf: int | None = None,
    meta: dict[str, Any] | None = None,
    iat: int | None = None,
) -> dict[str, Any]:
    """Sign a manifest describing the signer's own agent.

    ``subject`` is taken from the signer rather than accepted as input, because
    a manifest is self-issued by definition (§2.2).
    """
    issued_at = now_seconds() if iat is None else iat

    if (exp is None) == (ttl_seconds is None):
        raise _malformed('exactly one of "exp" or "ttl_seconds" must be supplied')
    expiry = exp if exp is not None else issued_at + int(ttl_seconds)  # type: ignore[arg-type]

    raw: dict[str, Any] = {"subject": signer.did, "name": name}
    if description is not None:
        raw["description"] = description
    if domains is not None:
        raw["domains"] = list(domains)
    raw["endpoints"] = [dict(e) for e in endpoints]
    raw["capabilities"] = [dict(c) for c in capabilities]
    if delegation is not None:
        raw["delegation"] = delegation
    raw["exp"] = expiry
    if nbf is not None:
        raw["nbf"] = nbf
    if meta is not None:
        raw["meta"] = meta

    payload = assert_manifest_payload(raw, "issue_manifest")
    return sign_envelope(signer, MANIFEST_TYPE, payload, iat=issued_at)


def origin_verifies_domain(origin: ManifestOrigin | None, domain: str) -> bool:
    """Does an origin establish control of a claimed domain? (§4)

    Only HTTPS retrieval from the domain itself, via the well-known path or a
    DNS record published under it, binds a DID to a domain. A manifest relayed
    by a registry or a peer proves authorship and nothing about any domain.
    """
    if origin is None or not origin.https:
        return False
    if origin.via not in ("well-known", "dns"):
        return False
    return normalize_domain(origin.domain) == normalize_domain(domain)


def verify_manifest(
    value: object,
    *,
    origin: ManifestOrigin | None = None,
    require_domain: str | None = None,
    now: int | None = None,
    clock_skew_seconds: int = 60,
) -> ResolvedManifest:
    """Verify a manifest per §5."""
    current = now_seconds() if now is None else now
    skew = clock_skew_seconds

    # Step 1: envelope.
    verified = verify_envelope(
        value, expected_type=MANIFEST_TYPE, clock_skew_seconds=skew, now=current
    )
    envelope = verified.envelope

    # Steps 2, 4, 5: payload structure, endpoint references, id uniqueness.
    payload = assert_manifest_payload(verified.payload)

    # Step 3: self-issued.
    if payload["subject"] != envelope["iss"]:
        raise AddError(
            "MANIFEST_SUBJECT_MISMATCH",
            f"manifest subject {payload['subject']} does not match issuer {envelope['iss']}",
            subject=payload["subject"],
            issuer=envelope["iss"],
        )

    # Step 6: validity window.
    nbf = payload.get("nbf", envelope["iat"])
    if current + skew < nbf:
        raise AddError("MANIFEST_NOT_YET_VALID", "manifest is not yet valid", nbf=nbf, now=current)
    if current - skew > payload["exp"]:
        raise AddError("MANIFEST_EXPIRED", "manifest has expired", exp=payload["exp"], now=current)

    # Step 7: origin partitions claimed domains.
    claimed = payload.get("domains", [])
    verified_domains = [d for d in claimed if origin_verifies_domain(origin, d)]
    unverified_domains = [d for d in claimed if not origin_verifies_domain(origin, d)]

    if require_domain is not None:
        required = normalize_domain(require_domain)
        if not any(normalize_domain(d) == required for d in verified_domains):
            raise AddError(
                "MANIFEST_DOMAIN_UNVERIFIED",
                f"manifest does not establish control of {required}; "
                "a signature alone cannot bind a domain",
                required=required,
                claimed=claimed,
            )

    return ResolvedManifest(
        envelope=envelope,
        subject=payload["subject"],
        payload=payload,
        endpoints=payload["endpoints"],
        capabilities=payload["capabilities"],
        delegation=payload.get("delegation", {}),
        verified_domains=verified_domains,
        unverified_domains=unverified_domains,
        nbf=nbf,
        exp=payload["exp"],
        issued_at=envelope["iat"],
        origin=origin,
    )


__all__ = [
    "ENDPOINT_PROTOCOLS",
    "MANIFEST_TYPE",
    "PRICING_UNITS",
    "WELL_KNOWN_PATH",
    "ManifestOrigin",
    "ManifestOriginVia",
    "ResolvedManifest",
    "assert_manifest_payload",
    "issue_manifest",
    "normalize_domain",
    "origin_verifies_domain",
    "verify_manifest",
]
