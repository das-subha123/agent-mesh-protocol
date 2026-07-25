/**
 * Ability and resource matching (ADD-DELEG-00 §3, §4).
 *
 * These predicates are the entire authorization surface of the delegation
 * layer: if `permitsAbility` or `permitsResource` is too generous by one case,
 * every chain in the system is too generous. They are deliberately written to
 * be exhaustively enumerable rather than clever.
 */

import { AddError } from '@agentmesh/core';

/** Ability segments are restricted so that no separator can be smuggled in. */
const SEGMENT = /^[A-Za-z0-9._-]+$/;

/**
 * Validates an ability string per §3.
 *
 * Accepts `*`, `ns/*`, or `ns/action`. Everything else is rejected — including
 * empty segments, extra slashes, and wildcards in any other position.
 */
export function assertAbility(value: unknown, context: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new AddError('DELEGATION_MALFORMED', `${context}: ability must be a non-empty string`, {
      value: String(value),
    });
  }
  if (value === '*') return value;

  const parts = value.split('/');
  if (parts.length !== 2) {
    throw new AddError(
      'DELEGATION_MALFORMED',
      `${context}: ability must be "*", "namespace/*", or "namespace/action"; got ${JSON.stringify(value)}`,
      { value },
    );
  }
  const [namespace, action] = parts as [string, string];
  if (!SEGMENT.test(namespace)) {
    throw new AddError(
      'DELEGATION_MALFORMED',
      `${context}: ability namespace ${JSON.stringify(namespace)} is not [A-Za-z0-9._-]+`,
      { value },
    );
  }
  if (action !== '*' && !SEGMENT.test(action)) {
    throw new AddError(
      'DELEGATION_MALFORMED',
      `${context}: ability action ${JSON.stringify(action)} is not [A-Za-z0-9._-]+ or "*"`,
      { value },
    );
  }
  return value;
}

/** True when `value` names one concrete action (no wildcard). */
export function isConcreteAbility(value: string): boolean {
  return value !== '*' && !value.endsWith('/*');
}

/**
 * Does granted ability `granted` permit `requested`? (§3.1)
 *
 * Matching is case-sensitive, and only the explicit `/*` form widens — so
 * `ns/read` does not permit `ns/read-all`.
 */
export function permitsAbility(granted: string, requested: string): boolean {
  if (granted === '*') return true;
  if (granted === requested) return true;
  if (granted.endsWith('/*')) {
    // Retain the slash so `ns/*` cannot reach `nsother/...`.
    const prefix = granted.slice(0, -1);
    return requested.startsWith(prefix);
  }
  return false;
}

/** Is every ability in `child` permitted by some ability in `parent`? (§3.2) */
export function attenuatesAbilities(parent: readonly string[], child: readonly string[]): boolean {
  return child.every((requested) => parent.some((granted) => permitsAbility(granted, requested)));
}

/** Returns the first ability in `child` that `parent` does not permit, if any. */
export function findAbilityEscalation(
  parent: readonly string[],
  child: readonly string[],
): string | undefined {
  return child.find((requested) => !parent.some((granted) => permitsAbility(granted, requested)));
}

/** Validates a resource string per §4. */
export function assertResource(value: unknown, context: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new AddError('DELEGATION_MALFORMED', `${context}: resource must be a non-empty string`, {
      value: String(value),
    });
  }
  // A bare `*` is the only place a wildcard may stand alone; otherwise it must
  // terminate a `/`-delimited prefix.
  if (value !== '*' && value.includes('*') && !value.endsWith('/*')) {
    throw new AddError(
      'DELEGATION_MALFORMED',
      `${context}: resource wildcard is only valid as "*" or a trailing "/*"; got ${JSON.stringify(value)}`,
      { value },
    );
  }
  if (value.endsWith('/*') && value.slice(0, -2).includes('*')) {
    throw new AddError(
      'DELEGATION_MALFORMED',
      `${context}: resource may contain at most one wildcard; got ${JSON.stringify(value)}`,
      { value },
    );
  }
  return value;
}

/** True when `value` names one concrete resource (no wildcard). */
export function isConcreteResource(value: string): boolean {
  return value !== '*' && !value.endsWith('/*');
}

/**
 * Does granted resource `granted` permit `requested`? (§4.1)
 *
 * Comparison is byte-for-byte. No URI normalization is performed, deliberately:
 * a verifier that normalizes differently from the issuer grants access the
 * issuer never intended, and that mismatch is a classic authorization bypass.
 */
export function permitsResource(granted: string, requested: string): boolean {
  if (granted === '*') return true;
  if (granted === requested) return true;
  if (granted.endsWith('/*')) {
    // `.../docs/*` yields the prefix `.../docs/`, so `.../docsecret` cannot match.
    const prefix = granted.slice(0, -1);
    return requested.startsWith(prefix);
  }
  return false;
}
