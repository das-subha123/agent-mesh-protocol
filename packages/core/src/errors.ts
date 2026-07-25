/**
 * Error taxonomy for the ADD Protocol.
 *
 * Every failure surfaced by a conformant implementation carries a stable
 * machine-readable `code`, so peers can react programmatically instead of
 * pattern-matching on human-readable strings.
 */

export type AddErrorCode =
  // Encoding / wire format
  | 'ENCODING_INVALID'
  | 'CANONICALIZATION_FAILED'
  // Identity
  | 'DID_UNSUPPORTED_METHOD'
  | 'DID_MALFORMED'
  | 'KEY_INVALID'
  // Envelope
  | 'ENVELOPE_MALFORMED'
  | 'ENVELOPE_VERSION_UNSUPPORTED'
  | 'ENVELOPE_TYPE_MISMATCH'
  | 'SIGNATURE_INVALID'
  | 'ISSUER_MISMATCH'
  | 'CLOCK_SKEW';

export class AddError extends Error {
  /**
   * A stable code from the ADD registry. Typed as `string` rather than the
   * core union because layers above (ADD-DELEG, ADD-DISCO, ADD-ATTEST) extend
   * the registry with their own codes and raise the same error class.
   */
  readonly code: string;
  readonly details: Readonly<Record<string, unknown>>;

  constructor(code: string, message: string, details: Record<string, unknown> = {}) {
    super(`[${code}] ${message}`);
    this.name = 'AddError';
    this.code = code;
    this.details = Object.freeze({ ...details });
  }
}

/** Narrowing helper for callers that catch broadly. */
export function isAddError(value: unknown): value is AddError {
  return value instanceof AddError;
}
