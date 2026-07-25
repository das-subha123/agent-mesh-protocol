"""Exact-match manifest registries (ADD-DISCO-00 §6).

A registry indexes verified manifests and answers "who offers this ability on
this resource". It performs no ranking and holds no embeddings; semantic
ordering is a separate, optional layer over the candidate set produced here.
"""

from __future__ import annotations

import threading
from typing import Any, Protocol

from agentmesh.core import AddError, now_seconds
from agentmesh.delegation import permits_ability, permits_resource

from .manifest import ManifestOrigin, ResolvedManifest, verify_manifest


class ManifestRegistry(Protocol):
    def publish(
        self, value: object, *, origin: ManifestOrigin | None = None, now: int | None = None
    ) -> ResolvedManifest: ...

    def get(self, did: str, now: int | None = None) -> ResolvedManifest | None: ...

    def find(
        self, *, ability: str, resource: str | None = None, now: int | None = None
    ) -> list[ResolvedManifest]: ...


class InMemoryManifestRegistry:
    """Reference :class:`ManifestRegistry` backed by a dict.

    Matching reuses the ADD-DELEG predicates unchanged. A registry that matched
    more loosely than the delegation layer would return agents that cannot be
    delegated to; one that matched more strictly would hide agents that can.
    """

    def __init__(self) -> None:
        self._by_subject: dict[str, ResolvedManifest] = {}
        self._lock = threading.Lock()

    def publish(
        self,
        value: object,
        *,
        origin: ManifestOrigin | None = None,
        now: int | None = None,
        **verify_options: Any,
    ) -> ResolvedManifest:
        """Verify and index a manifest. Rejects anything that fails §5."""
        resolved = verify_manifest(value, origin=origin, now=now, **verify_options)

        with self._lock:
            # Monotonic replacement (§6.2): a captured older manifest must not
            # be replayable to reinstate endpoints the subject has retired.
            existing = self._by_subject.get(resolved.subject)
            if existing is not None and resolved.issued_at <= existing.issued_at:
                return existing
            self._by_subject[resolved.subject] = resolved
            return resolved

    def get(self, did: str, now: int | None = None) -> ResolvedManifest | None:
        current = now_seconds() if now is None else now
        with self._lock:
            manifest = self._by_subject.get(did)
            if manifest is None:
                return None
            # A registry must never return an expired manifest (§6.2).
            if manifest.exp < current:
                del self._by_subject[did]
                return None
            return manifest

    def find(
        self, *, ability: str, resource: str | None = None, now: int | None = None
    ) -> list[ResolvedManifest]:
        current = now_seconds() if now is None else now
        with self._lock:
            candidates = list(self._by_subject.values())

        matches = [
            manifest
            for manifest in candidates
            if manifest.exp >= current
            and any(
                permits_ability(capability["ability"], ability)
                and (resource is None or permits_resource(capability["on"], resource))
                for capability in manifest.capabilities
            )
        ]
        # Deterministic order, so two registries with the same contents agree.
        return sorted(matches, key=lambda manifest: manifest.subject)

    def reset(self) -> None:
        """Test and operational helper: drop everything."""
        with self._lock:
            self._by_subject.clear()


def require_manifest(
    registry: ManifestRegistry, did: str, now: int | None = None
) -> ResolvedManifest:
    """Fetch a subject's manifest or raise ``REGISTRY_NOT_FOUND``."""
    manifest = registry.get(did, now)
    if manifest is None:
        raise AddError("REGISTRY_NOT_FOUND", f"no manifest indexed for {did}", did=did)
    return manifest


__all__ = ["InMemoryManifestRegistry", "ManifestRegistry", "require_manifest"]
