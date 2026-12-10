/**
 * investigations.js — the analyst's own records about each finding: a status and a note.
 *
 * A Map  finding id -> { status, note, updated }  supports the full record life cycle:
 * create (first status or note), read, update, and delete (back to "open" with no note).
 * Marking a finding "false positive" removes it from the risk score (see risk.js `dismissed`).
 * Saved in localStorage, so it is validated on the way back in: saved data can be edited by hand.
 */
export const STATUSES = new Map([
  ['open', 'Open'],
  ['acknowledged', 'Acknowledged'],
  ['resolved', 'Resolved'],
  ['false-positive', 'False positive'],
]);
export const MAX_NOTE = 500;
const MAX_ID = 200;

const EMPTY = Object.freeze({ status: 'open', note: '', updated: null });

export class InvestigationLog {
  #entries = new Map();

  get size() {
    return this.#entries.size;
  }

  get(id) {
    return this.#entries.get(id) ?? EMPTY;
  }

  setStatus(id, status, now = Date.now()) {
    if (!STATUSES.has(status)) throw new RangeError(`Unknown status "${String(status).slice(0, 30)}"`);
    return this.#put(id, { ...this.get(id), status, updated: now });
  }

  setNote(id, text, now = Date.now()) {
    const note = String(text ?? '').trim();
    if (note.length > MAX_NOTE) throw new RangeError(`Notes are limited to ${MAX_NOTE} characters (this one has ${note.length}).`);
    return this.#put(id, { ...this.get(id), note, updated: now });
  }

  /** Ids of findings an analyst marked as false positives (a Set, for risk.js). */
  dismissed() {
    const ids = new Set();
    for (const [id, e] of this.#entries) if (e.status === 'false-positive') ids.add(id);
    return ids;
  }

  toJSON() {
    return [...this.#entries];
  }

  /** Rebuild from saved data. Invalid entries are skipped and counted, never trusted. */
  static fromJSON(data) {
    const log = new InvestigationLog();
    let skipped = 0;
    for (const item of Array.isArray(data) ? data : []) {
      const [id, e] = Array.isArray(item) ? item : [];
      const valid = typeof id === 'string' && id.length > 0 && id.length <= MAX_ID
        && STATUSES.has(e?.status)
        && typeof e.note === 'string' && e.note.length <= MAX_NOTE
        && (e.updated === null || Number.isFinite(e.updated));
      if (valid) log.#put(id, { status: e.status, note: e.note, updated: e.updated });
      else skipped++;
    }
    return { log, skipped };
  }

  #put(id, entry) {
    if (typeof id !== 'string' || !id || id.length > MAX_ID) throw new RangeError('Invalid finding id');
    if (entry.status === 'open' && !entry.note) this.#entries.delete(id);   // nothing left to remember
    else this.#entries.set(id, entry);
    return this.get(id);
  }
}
