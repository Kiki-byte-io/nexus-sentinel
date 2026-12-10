/**
 * parser.js — turns one text line into one event object, or explains why it can't.
 *
 * Expected format (one event per line):
 *   2026-11-18T16:38:02Z auth.fail user=j.doe@example.test src=198.51.100.17 reason=bad_password ua="python-requests/2.31"
 */

/** Every event type the analyser understands (a Set: fast .has() lookups). */
export const EVENT_TYPES = new Set(['auth.fail', 'auth.ok', 'auth.lock', 'mfa.push', 'mfa.deny', 'mfa.approve']);

/** Events that only make sense with a source address. */
const NEEDS_SRC = new Set(['auth.fail', 'auth.ok', 'mfa.push']);

const LINE_RE = /^(\S+)\s+(\S+)\s*(.*)$/;                           // timestamp, type, the rest
const FIELD_RE = /(\w+)=(?:"((?:[^"\\]|\\.)*)"|(\S+))/g;           // key=value or key="quoted value"
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const OCTET = '(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4_RE = new RegExp(`^${OCTET}(\\.${OCTET}){3}$`);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const isIPv4 = (value) => typeof value === 'string' && IPV4_RE.test(value);

/** Thrown for a line we can't read. Other errors are real bugs and are not caught as ParseError.
 *  `code` groups rejections by cause for the processing panel (see REJECT_REASONS). */
export class ParseError extends Error {
  constructor(message, code = 'invalid') {
    super(message);
    this.name = 'ParseError';
    this.code = code;
  }
}

/** Why a line was rejected: code -> short label (a Map keeps this order in the UI). */
export const REJECT_REASONS = new Map([
  ['incomplete', 'Incomplete line'],
  ['bad-timestamp', 'Timestamp not ISO 8601 UTC'],
  ['bad-date', 'Impossible date'],
  ['unknown-event', 'Unknown event type'],
  ['bad-user', 'Missing or invalid user'],
  ['bad-ip', 'Invalid IPv4 address'],
  ['missing-src', 'Missing source address'],
]);

const clip = (s, n = 40) => (s.length > n ? `${s.slice(0, n)}…` : s);

/**
 * @param {string} text   one raw line
 * @param {number} lineNo its 1-based line number (kept for error messages)
 * @returns {object|null} an event record, or null for blank and # comment lines
 * @throws  {ParseError}  when the line is malformed
 */
export function parseLine(text, lineNo) {
  const line = text.trim();
  if (!line || line.startsWith('#')) return null;

  const m = LINE_RE.exec(line);
  if (!m) throw new ParseError('Line is incomplete (needs at least a timestamp and an event type)', 'incomplete');
  const [, tsRaw, type, rest] = m;

  if (!ISO_RE.test(tsRaw)) throw new ParseError(`Timestamp "${clip(tsRaw)}" is not ISO 8601 UTC (e.g. 2026-11-18T16:38:02Z)`, 'bad-timestamp');
  const ts = Date.parse(tsRaw);
  if (Number.isNaN(ts)) throw new ParseError(`Timestamp "${clip(tsRaw)}" is not a real date`, 'bad-date');
  if (!EVENT_TYPES.has(type)) throw new ParseError(`Unknown event type "${clip(type)}"`, 'unknown-event');

  const fields = {};
  for (const f of rest.matchAll(FIELD_RE)) fields[f[1]] = f[2] !== undefined ? f[2].replace(/\\"/g, '"') : f[3];

  if (!fields.user || !EMAIL_RE.test(fields.user)) throw new ParseError('Missing or invalid user= (expected an email address)', 'bad-user');
  if (fields.src !== undefined && !isIPv4(fields.src)) throw new ParseError(`Invalid IPv4 address "${clip(fields.src)}"`, 'bad-ip');
  if (NEEDS_SRC.has(type) && !fields.src) throw new ParseError(`"${type}" needs a src= address`, 'missing-src');

  return {
    line: lineNo,
    ts,
    type,
    user: fields.user.toLowerCase(),
    ip: fields.src ?? null,
    reason: fields.reason ?? null,   // why a sign-in failed or an account locked, e.g. bad_password
    method: fields.method ?? null,   // how a sign-in succeeded, e.g. password+totp (MFA evidence)
    policy: fields.policy ?? null,   // which rule locked the account, e.g. lockout_10_fails
    ua: fields.ua ?? '',
    raw: line,                       // the original text, shown in the expanded event row
  };
}
