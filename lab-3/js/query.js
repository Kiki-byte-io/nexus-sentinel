/**
 * query.js — the search box language.
 *   free text           matches anywhere (account, address, type, detail, user-agent)
 *   ip:203.0.113.42     exact address;  ip:203.0.113.  = every address starting with that
 *   user:rivera  type:fail  reason:bad  method:totp  policy:lockout  ua:python
 * Unknown keys or empty values produce a readable error instead of silently matching nothing.
 */
import { EVENT_TYPES } from './parser.js';

const KEYS = new Set(['ip', 'user', 'type', 'reason', 'method', 'policy', 'ua']);
export const MAX_QUERY_LENGTH = 200;

export function parseQuery(input) {
  const raw = String(input ?? '');
  const result = { text: [], fields: new Map(), errors: [] };
  if (raw.length > MAX_QUERY_LENGTH) result.errors.push(`Search is limited to ${MAX_QUERY_LENGTH} characters; the rest was ignored.`);
  const q = raw.slice(0, MAX_QUERY_LENGTH).trim();
  if (!q) return result;

  for (const token of q.split(/\s+/)) {
    const colon = token.indexOf(':');
    if (colon <= 0) {
      result.text.push(token.toLowerCase());
      continue;
    }
    const key = token.slice(0, colon).toLowerCase();
    const value = token.slice(colon + 1).toLowerCase();
    if (!KEYS.has(key)) {
      result.errors.push(`Unknown filter "${key}:". Use ip:, user:, type:, reason:, method:, policy: or ua:.`);
    } else if (!value) {
      result.errors.push(`"${key}:" needs a value, for example ${key === 'ip' ? 'ip:203.0.113.42' : `${key}:fail`}.`);
    } else if (key === 'type' && ![...EVENT_TYPES].some((t) => t.includes(value))) {
      result.errors.push(`No event type matches "${value}". Types are: ${[...EVENT_TYPES].join(', ')}.`);
    } else {
      result.fields.set(key, value);
    }
  }
  return result;
}

/**
 * Every filter the Events table applies, as one pure function (so it can be unit-tested).
 * `evidence` is a Set of the exact record objects behind a finding: when it is given, the table
 * shows precisely those events, not "everything from that address in that time range".
 */
export function filterRecords(records, { evidence = null, typeFilter = 'all', range = null, risky = null, query = parseQuery('') } = {}) {
  return records.filter((r) =>
    (!evidence || evidence.has(r))
    && (typeFilter === 'all' || r.type === typeFilter)
    && (!range || (r.ts >= range.start && r.ts <= range.end))
    && (!risky || risky.has(r.ip))
    && matches(r, query));
}

export function matches(rec, query) {
  for (const [key, value] of query.fields) {
    const field = rec[key];
    if (!field) return false;
    const f = String(field).toLowerCase();
    if (key === 'ip') {
      if (value.endsWith('.') ? !f.startsWith(value) : f !== value) return false;
    } else if (!f.includes(value)) {
      return false;
    }
  }
  if (query.text.length) {
    const haystack = `${rec.user} ${rec.ip ?? ''} ${rec.type} ${rec.reason ?? ''} ${rec.method ?? ''} ${rec.policy ?? ''} ${rec.ua}`.toLowerCase();
    return query.text.every((t) => haystack.includes(t));
  }
  return true;
}

/** One page of rows. The page number is clamped, so a page that no longer exists after filtering
 *  shows the last real page instead of an empty table. */
export function paginate(rows, page, size) {
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const p = Math.min(Math.max(0, Math.trunc(Number(page) || 0)), pages - 1);
  const from = p * size;
  return { rows: rows.slice(from, from + size), page: p, pages, from, to: Math.min(from + size, rows.length), total: rows.length };
}
