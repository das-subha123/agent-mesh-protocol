/**
 * Exact-match manifest registries (ADD-DISCO-00 §6).
 *
 * A registry indexes verified manifests and answers "who offers this ability
 * on this resource". It performs no ranking and holds no embeddings; semantic
 * ordering is a separate, optional layer over the candidate set produced here.
 */

import { AddError, nowSeconds } from '@agentmesh/core';
import { permitsAbility, permitsResource } from '@agentmesh/delegation';

import {
  verifyManifest,
  type ManifestOrigin,
  type ResolvedManifest,
} from './manifest.js';

export interface ManifestQuery {
  /** Ability the caller needs performed. */
  readonly ability: string;
  /** Concrete resource, if the caller has one in mind. */
  readonly resource?: string;
  /** Evaluation time; defaults to now. */
  readonly now?: number;
}

export interface PublishOptions {
  readonly origin?: ManifestOrigin | undefined;
  readonly now?: number;
  readonly clockSkewSeconds?: number;
}

export interface ManifestRegistry {
  /** Verifies and indexes a manifest. Rejects anything that fails §5. */
  publish(value: unknown, options?: PublishOptions): Promise<ResolvedManifest>;
  /** The current manifest for a subject. */
  get(did: string, now?: number): Promise<ResolvedManifest | undefined>;
  /** Every unexpired manifest offering a matching capability. */
  find(query: ManifestQuery): Promise<ResolvedManifest[]>;
}

/**
 * Reference {@link ManifestRegistry} backed by a `Map`.
 *
 * Matching reuses the ADD-DELEG predicates unchanged. A registry that matched
 * more loosely than the delegation layer would return agents that cannot be
 * delegated to; one that matched more strictly would hide agents that can.
 */
export class InMemoryManifestRegistry implements ManifestRegistry {
  readonly #bySubject = new Map<string, ResolvedManifest>();

  async publish(value: unknown, options: PublishOptions = {}): Promise<ResolvedManifest> {
    const resolved = await verifyManifest(value, options);

    // Monotonic replacement (§6.2): a captured older manifest must not be
    // replayable to reinstate endpoints the subject has since retired.
    const existing = this.#bySubject.get(resolved.subject);
    if (existing !== undefined && resolved.issuedAt <= existing.issuedAt) {
      return existing;
    }

    this.#bySubject.set(resolved.subject, resolved);
    return resolved;
  }

  async get(did: string, now: number = nowSeconds()): Promise<ResolvedManifest | undefined> {
    const manifest = this.#bySubject.get(did);
    if (manifest === undefined) return undefined;
    // A registry must never return an expired manifest (§6.2).
    if (manifest.exp < now) {
      this.#bySubject.delete(did);
      return undefined;
    }
    return manifest;
  }

  async find(query: ManifestQuery): Promise<ResolvedManifest[]> {
    const now = query.now ?? nowSeconds();
    const matches: ResolvedManifest[] = [];

    for (const manifest of this.#bySubject.values()) {
      if (manifest.exp < now) continue;
      const offers = manifest.capabilities.some(
        (capability) =>
          permitsAbility(capability.ability, query.ability) &&
          (query.resource === undefined || permitsResource(capability.on, query.resource)),
      );
      if (offers) matches.push(manifest);
    }

    // Deterministic order, so two registries with the same contents agree.
    return matches.sort((a, b) => (a.subject < b.subject ? -1 : a.subject > b.subject ? 1 : 0));
  }

  /** Test and operational helper: drop everything. */
  reset(): void {
    this.#bySubject.clear();
  }
}

/** Convenience: fetches a subject's manifest or throws `REGISTRY_NOT_FOUND`. */
export async function requireManifest(
  registry: ManifestRegistry,
  did: string,
  now?: number,
): Promise<ResolvedManifest> {
  const manifest = await registry.get(did, now);
  if (manifest === undefined) {
    throw new AddError('REGISTRY_NOT_FOUND', `no manifest indexed for ${did}`, { did });
  }
  return manifest;
}
