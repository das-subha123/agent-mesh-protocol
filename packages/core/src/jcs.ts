/**
 * JSON Canonicalization Scheme (RFC 8785).
 *
 * Signatures in ADD are computed over canonical JSON rather than over a
 * transport-specific encoding. That choice is deliberate: an implementer in any
 * language can reproduce the exact signing bytes from a parsed object, and
 * envelopes stay legible to a human reading a packet capture. The cost is that
 * every implementation must agree on canonical form to the byte — hence RFC
 * 8785 rather than a bespoke scheme.
 */

import { AddError } from './errors.js';

/** Values that may appear in an ADD payload. */
export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

/**
 * Serializes a value to its RFC 8785 canonical form.
 *
 * Object keys are ordered by UTF-16 code unit, no insignificant whitespace is
 * emitted, and `undefined` members are dropped (matching `JSON.stringify`).
 * Non-finite numbers are rejected outright: `JSON.stringify` would silently
 * coerce them to `null`, which would let two different payloads produce one
 * signature.
 */
export function canonicalize(value: unknown): string {
  return serialize(value, new WeakSet<object>(), '');
}

function serialize(value: unknown, seen: WeakSet<object>, path: string): string {
  if (value === null) return 'null';

  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';

    case 'number':
      if (!Number.isFinite(value)) {
        throw new AddError(
          'CANONICALIZATION_FAILED',
          `non-finite number cannot be canonicalized at ${path || '<root>'}`,
          { path, value: String(value) },
        );
      }
      // ECMAScript Number::toString is the serialization RFC 8785 mandates, and
      // JSON.stringify applies exactly that for finite values. `-0` normalizes
      // to `0` so it cannot produce a second encoding of the same value.
      return JSON.stringify(Object.is(value, -0) ? 0 : value);

    case 'string':
      // JSON.stringify already emits the shortest-escape form RFC 8785 requires.
      return JSON.stringify(value);

    case 'object':
      break;

    default:
      throw new AddError(
        'CANONICALIZATION_FAILED',
        `value of type ${typeof value} cannot be canonicalized at ${path || '<root>'}`,
        { path, type: typeof value },
      );
  }

  const object = value as object;
  if (seen.has(object)) {
    throw new AddError('CANONICALIZATION_FAILED', `circular reference at ${path || '<root>'}`, {
      path,
    });
  }
  seen.add(object);

  try {
    if (Array.isArray(object)) {
      const items = object.map((item, index) =>
        // Array holes and `undefined` members serialize as `null`, per JSON.
        item === undefined ? 'null' : serialize(item, seen, `${path}[${index}]`),
      );
      return `[${items.join(',')}]`;
    }

    if (!isPlainObject(object)) {
      throw new AddError(
        'CANONICALIZATION_FAILED',
        `only plain objects and arrays can be canonicalized; got ${describe(object)} at ${path || '<root>'}`,
        { path },
      );
    }

    // RFC 8785 orders members by UTF-16 code unit, which is what the default
    // string comparison in ECMAScript already does.
    const keys = Object.keys(object).sort();
    const members: string[] = [];
    for (const key of keys) {
      const member = (object as Record<string, unknown>)[key];
      if (member === undefined) continue;
      members.push(`${JSON.stringify(key)}:${serialize(member, seen, `${path}.${key}`)}`);
    }
    return `{${members.join(',')}}`;
  } finally {
    seen.delete(object);
  }
}

function isPlainObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function describe(value: object): string {
  return (value.constructor as { name?: string } | undefined)?.name ?? 'object';
}
