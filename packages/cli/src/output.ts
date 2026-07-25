/**
 * Terminal output helpers.
 *
 * Zero dependencies, and colour is opt-out via `NO_COLOR` and automatically
 * disabled when stdout is not a TTY — so piping `agent-mesh inspect` into
 * another tool yields clean text rather than escape codes.
 */

const colourEnabled =
  process.env['NO_COLOR'] === undefined &&
  process.env['TERM'] !== 'dumb' &&
  process.stdout.isTTY === true;

const wrap = (code: string) => (text: string) => (colourEnabled ? `[${code}m${text}[0m` : text);

export const style = {
  bold: wrap('1'),
  dim: wrap('2'),
  red: wrap('31'),
  green: wrap('32'),
  yellow: wrap('33'),
  blue: wrap('34'),
  magenta: wrap('35'),
  cyan: wrap('36'),
  grey: wrap('90'),
};

/** Shortens a DID for display while keeping it recognizable. */
export function shortDid(did: string, keep = 8): string {
  const identifier = did.startsWith('did:key:') ? did.slice('did:key:'.length) : did;
  if (identifier.length <= keep * 2) return did;
  return `did:key:${identifier.slice(0, keep)}…${identifier.slice(-4)}`;
}

/** Shortens a multibase digest for display. */
export function shortDigest(digest: string, keep = 10): string {
  return digest.length <= keep + 2 ? digest : `${digest.slice(0, keep)}…`;
}

export function heading(text: string): string {
  return `\n${style.bold(text)}\n${style.grey('─'.repeat(Math.max(text.length, 8)))}`;
}

/** Renders `label: value` pairs with aligned labels. */
export function fields(entries: readonly (readonly [string, string])[]): string {
  const width = entries.reduce((max, [label]) => Math.max(max, label.length), 0);
  return entries
    .map(([label, value]) => `  ${style.grey(`${label.padEnd(width)} `)} ${value}`)
    .join('\n');
}

export const ok = (text: string): string => `${style.green('✓')} ${text}`;
export const fail = (text: string): string => `${style.red('✗')} ${text}`;
export const warn = (text: string): string => `${style.yellow('!')} ${text}`;
export const info = (text: string): string => `${style.blue('·')} ${text}`;

/** Formats an integer minor-unit amount for display, e.g. (USD, 250) -> "USD 2.50". */
export function formatMinor(currency: string, amountMinor: number): string {
  // Two decimal places covers the common currencies; ADD stores integers
  // precisely so that display formatting never affects what was authorized.
  const major = Math.floor(amountMinor / 100);
  const minor = String(amountMinor % 100).padStart(2, '0');
  return `${currency} ${major}.${minor}`;
}

export function jsonBlock(value: unknown): string {
  return JSON.stringify(value, null, 2)
    .split('\n')
    .map((line) => `  ${style.dim(line)}`)
    .join('\n');
}
