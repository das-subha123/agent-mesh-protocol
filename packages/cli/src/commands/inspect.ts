/**
 * `agent-mesh inspect`.
 *
 * Decodes and verifies any ADD artifact — a delegation token, a chain, an
 * invocation, a manifest, an acknowledgment, or a receipt — and explains what
 * it does and does not establish.
 *
 * The "does not establish" half matters as much as the first. A verified
 * envelope is not an authorized request (ADD-CORE-00 §7.1), a signed manifest
 * does not prove domain control (ADD-DISCO-00 §4), and an uncorroborated
 * receipt is not evidence (ADD-TRUST-00 §6). Each is stated in the output
 * rather than left for the reader to remember.
 */

import { AddError, envelopeDigest, verifyEnvelope } from '@agentmesh/core';
import { decodeToken, TOKEN_PREFIX } from '@agentmesh/delegation';
import { assertManifestPayload } from '@agentmesh/manifest';

import { fields, heading, jsonBlock, ok, shortDid, shortDigest, style, warn } from '../output.js';

export type ArtifactKind =
  | 'delegation-chain'
  | 'delegation'
  | 'invocation'
  | 'manifest'
  | 'ack'
  | 'receipt'
  | 'envelope'
  | 'unknown';

export interface InspectResult {
  readonly kind: ArtifactKind;
  readonly value: unknown;
  /** One entry per envelope examined, in the order encountered. */
  readonly envelopes: readonly EnvelopeReport[];
  readonly caveats: readonly string[];
}

export interface EnvelopeReport {
  readonly index: number;
  readonly typ: string;
  readonly issuer: string;
  readonly iat: number;
  readonly digest: string;
  readonly signatureValid: boolean;
  readonly error: string | undefined;
  readonly payload: unknown;
}

const TYPE_TO_KIND: Record<string, ArtifactKind> = {
  'add/delegation': 'delegation',
  'add/invocation': 'invocation',
  'add/manifest': 'manifest',
  'add/ack': 'ack',
  'add/receipt': 'receipt',
};

/** Parses CLI input: an `add1.` token, raw JSON, or a JSON array. */
export function parseArtifact(input: string): unknown {
  const trimmed = input.trim();
  if (trimmed.startsWith(TOKEN_PREFIX)) return decodeToken(trimmed, 1_048_576);
  try {
    return JSON.parse(trimmed) as unknown;
  } catch (cause) {
    throw new AddError(
      'CLI_INPUT_MALFORMED',
      'input is neither an add1. token nor valid JSON',
      { cause: cause instanceof Error ? cause.message : String(cause) },
    );
  }
}

function classify(value: unknown): ArtifactKind {
  if (Array.isArray(value)) {
    const first = value[0] as { typ?: string } | undefined;
    return first?.typ === 'add/delegation' ? 'delegation-chain' : 'unknown';
  }
  const typ = (value as { typ?: string } | null)?.typ;
  if (typeof typ !== 'string') return 'unknown';
  return TYPE_TO_KIND[typ] ?? 'envelope';
}

/** Verifies every envelope in an artifact without throwing on failure. */
export async function inspectArtifact(
  value: unknown,
  options: { readonly now?: number } = {},
): Promise<InspectResult> {
  const kind = classify(value);
  const envelopes: EnvelopeReport[] = [];
  const items = Array.isArray(value) ? value : [value];

  for (const [index, item] of items.entries()) {
    const raw = item as { typ?: string; iss?: string; iat?: number; payload?: unknown };
    let signatureValid = false;
    let error: string | undefined;

    try {
      // Historical artifacts must still be inspectable, so freshness is not
      // enforced here — only the signature is being reported.
      await verifyEnvelope(item, {
        clockSkewSeconds: Number.MAX_SAFE_INTEGER,
        ...(options.now === undefined ? {} : { now: options.now }),
      });
      signatureValid = true;
    } catch (cause) {
      error = cause instanceof Error ? cause.message : String(cause);
    }

    let digest = '(unavailable)';
    try {
      digest = envelopeDigest(item as never);
    } catch {
      // A malformed envelope has no digest; the error is already reported.
    }

    envelopes.push({
      index,
      typ: raw?.typ ?? '(none)',
      issuer: raw?.iss ?? '(none)',
      iat: raw?.iat ?? 0,
      digest,
      signatureValid,
      error,
      payload: raw?.payload,
    });
  }

  return { kind, value, envelopes, caveats: caveatsFor(kind, value) };
}

/**
 * What a valid signature on this artifact still does not establish.
 *
 * Printed unconditionally, because the whole class of ADD misuse is treating
 * "the signature checks out" as a stronger conclusion than it is.
 */
function caveatsFor(kind: ArtifactKind, value: unknown): string[] {
  switch (kind) {
    case 'delegation':
    case 'delegation-chain':
      return [
        'A valid chain proves the holder MAY act. It does not prove the presenter IS the holder — a chain alone is a bearer credential.',
        'Nothing here checks the root against a trusted set. Verification requires an explicit trustedRoots list.',
        'Stateful caveats (budgets, invocation counts) cannot be evaluated without a consumption ledger.',
      ];
    case 'invocation':
      return [
        'Proof of possession is only established when checked against the chain it names.',
        'Replay protection comes from a nonce store, not from the signature.',
      ];
    case 'manifest': {
      const domains = (() => {
        try {
          return assertManifestPayload((value as { payload?: unknown })?.payload).domains ?? [];
        } catch {
          return [];
        }
      })();
      const claim =
        domains.length > 0
          ? `This manifest claims ${domains.map((d) => style.bold(d)).join(', ')} — UNVERIFIED here. A domain is only proven by fetching the manifest over HTTPS from it.`
          : 'This manifest claims no domains.';
      return [claim, 'Capabilities and prices are self-asserted marketing copy signed by their author.'];
    }
    case 'receipt':
      return [
        'Grade is `unattested` without the invocation it names: this signature alone does not prove the interaction occurred.',
        'Corroboration requires the invocation, and the subject’s acknowledgment where applicable.',
      ];
    case 'ack':
      return ['An acknowledgment records acceptance only. It asserts nothing about the outcome.'];
    default:
      return ['A verified envelope is not an authorized request.'];
  }
}

export function renderInspect(result: InspectResult): string {
  const lines: string[] = [];

  const label =
    result.kind === 'delegation-chain'
      ? `delegation chain (${result.envelopes.length} link${result.envelopes.length === 1 ? '' : 's'})`
      : result.kind;
  lines.push(heading(`ADD artifact: ${style.cyan(label)}`));

  for (const envelope of result.envelopes) {
    const prefix = result.envelopes.length > 1 ? `[${envelope.index}] ` : '';
    lines.push('');
    lines.push(
      `  ${style.bold(prefix + envelope.typ)}  ${
        envelope.signatureValid
          ? style.green('signature valid')
          : style.red('signature INVALID')
      }`,
    );
    lines.push(
      fields([
        ['issuer', `${style.cyan(shortDid(envelope.issuer))}`],
        ['issued', `${envelope.iat} ${style.grey(`(${new Date(envelope.iat * 1000).toISOString()})`)}`],
        ['digest', style.magenta(shortDigest(envelope.digest, 16))],
      ]),
    );
    if (envelope.error !== undefined) {
      lines.push(`  ${style.red(envelope.error)}`);
    }
    lines.push(jsonBlock(envelope.payload));
  }

  if (result.caveats.length > 0) {
    lines.push(heading('What this does NOT establish'));
    for (const caveat of result.caveats) {
      lines.push(`  ${warn(caveat)}`);
    }
  }

  const allValid = result.envelopes.every((envelope) => envelope.signatureValid);
  lines.push('');
  lines.push(
    allValid
      ? ok(`${result.envelopes.length} signature(s) verified`)
      : style.red('one or more signatures did not verify'),
  );

  return lines.join('\n');
}
