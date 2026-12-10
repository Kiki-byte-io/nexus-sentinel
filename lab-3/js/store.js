/**
 * store.js — the data model.
 *
 *   records   Array of event objects, in time order (the source of truth)
 *   byIp      Map  ip   -> stats object for that address (with a Set of accounts it tried)
 *   byUser    Map  user -> stats object for that account (with a Set of addresses used)
 *   typeCounts Map type -> how many events of that type
 *   rejectCounts Map rejection code -> how many lines were rejected for that reason
 *
 * Indexes are updated on every add(), so new events (Live mode) never need a full rebuild.
 */
const MAX_MALFORMED_KEPT = 200;

export class LogStore {
  constructor() {
    this.records = [];
    this.byIp = new Map();
    this.byUser = new Map();
    this.typeCounts = new Map();
    this.malformed = [];        // the first 200 unreadable lines, for the error panel
    this.malformedCount = 0;    // all unreadable lines
    this.rejectCounts = new Map();
    this.ignoredLines = 0;      // blank lines and # comments (not errors)
    this.linesRead = 0;         // every line of the input: accepted + rejected + ignored
    this.sorted = true;
  }

  /** Add one event and update every index in O(1). */
  add(rec) {
    const last = this.records.at(-1);
    if (last && rec.ts < last.ts) this.sorted = false;   // logs can arrive out of order
    this.records.push(rec);
    this.typeCounts.set(rec.type, (this.typeCounts.get(rec.type) ?? 0) + 1);

    const u = this.#userStats(rec.user);
    u.records.push(rec);
    u.total++;
    if (rec.ip) u.ips.add(rec.ip);
    if (rec.type === 'auth.fail') u.fails++;
    else if (rec.type === 'auth.ok') u.oks++;
    else if (rec.type === 'auth.lock') u.locks++;
    else if (rec.type === 'mfa.deny') u.mfaDenies++;

    if (rec.ip) {
      const s = this.#ipStats(rec.ip);
      s.records.push(rec);
      s.total++;
      s.users.add(rec.user);
      if (rec.type === 'auth.fail') {
        s.fails++;
        s.failUsers.add(rec.user);
      } else if (rec.type === 'auth.ok') {
        s.oks++;
      }
      s.first = Math.min(s.first, rec.ts);
      s.last = Math.max(s.last, rec.ts);
    }
  }

  addMalformed(entry) {
    this.malformedCount++;
    const code = entry.code ?? 'invalid';
    this.rejectCounts.set(code, (this.rejectCounts.get(code) ?? 0) + 1);
    if (this.malformed.length < MAX_MALFORMED_KEPT) this.malformed.push(entry);
  }

  /** Detectors need time order. Sort only when something arrived out of order. */
  ensureSorted() {
    if (this.sorted) return;
    const byTime = (a, b) => a.ts - b.ts;
    this.records.sort(byTime);
    for (const s of this.byIp.values()) s.records.sort(byTime);
    for (const u of this.byUser.values()) u.records.sort(byTime);
    this.sorted = true;
  }

  count(type) {
    return this.typeCounts.get(type) ?? 0;
  }

  #userStats(user) {
    let u = this.byUser.get(user);
    if (!u) {
      u = { user, total: 0, fails: 0, oks: 0, locks: 0, mfaDenies: 0, ips: new Set(), records: [] };
      this.byUser.set(user, u);
    }
    return u;
  }

  #ipStats(ip) {
    let s = this.byIp.get(ip);
    if (!s) {
      s = { ip, total: 0, fails: 0, oks: 0, users: new Set(), failUsers: new Set(), first: Infinity, last: -Infinity, records: [] };
      this.byIp.set(ip, s);
    }
    return s;
  }
}
