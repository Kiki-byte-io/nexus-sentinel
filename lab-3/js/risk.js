/**
 * risk.js — the "intelligent enhancement": an explainable triage queue.
 *
 * Every suspicious address gets a 0–100 score built from a LEDGER of named reasons, so an
 * analyst can see WHY it ranks where it does. Three rules keep the ledger honest:
 *   1. Each piece of evidence is counted once. A second finding adds points only if it is built
 *      from events the first one didn't already use; a behaviour signal that is the very thing
 *      a finding measured (e.g. "40 accounts targeted" for credential stuffing) is shown, not re-counted.
 *   2. The ledger total is shown before the 0–100 clamp ("105, capped at 100").
 *   3. Deterministic: the same events, settings, lists and intel always give the same scores and order.
 * Threat intel is optional: if the lookup fails, the score says so instead of silently changing.
 */
import { SEVERITY_RANK, KIND_LABELS, AUTOMATION_UA } from './detect.js';

const SEVERITY_POINTS = { critical: 60, high: 40, medium: 20, info: 0 };
const EXTRA_FINDING_POINTS = 10;
const EXTRA_FINDING_LIMIT = 20;
/** Findings whose very definition is "many different accounts from one address". */
const BREADTH_KINDS = new Set(['credential-stuffing', 'password-spray']);
export const SCORE_MAX = 100;

export function actionFor(score) {
  if (score >= 70) return 'Block';
  if (score >= 40) return 'Rate-limit';
  return 'Watch';
}

const bySeverity = (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.start - b.start
  || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

/**
 * @param store      LogStore
 * @param findings   from detectAll()
 * @param options.reputation Map ip -> {status:'ok', value} | {status:'error', reason}
 * @param options.allowlist  Set of addresses never auto-blocked (e.g. office VPN)
 * @param options.blocklist  Set of addresses the analyst already blocked
 * @param options.dismissed  Set of finding ids an analyst marked "false positive" (not scored)
 * @returns rows {ip, score, raw, capped, floored, action, reasons:[{points, text, counted}], …}
 */
export function scoreIps(store, findings, {
  reputation = new Map(), allowlist = new Set(), blocklist = new Set(), dismissed = new Set(),
} = {}) {
  // Group findings by address (a finding about an account still came from somewhere).
  const findingsByIp = new Map();
  for (const f of findings) {
    for (const ip of f.ips) {
      if (!findingsByIp.has(ip)) findingsByIp.set(ip, []);
      findingsByIp.get(ip).push(f);
    }
  }

  // Candidates: anything with a finding, anything blocked, anything with 10+ failures.
  const candidates = new Set([...findingsByIp.keys(), ...blocklist]);
  for (const s of store.byIp.values()) if (s.fails >= 10) candidates.add(s.ip);

  const rows = [];
  for (const ip of candidates) {
    const stats = store.byIp.get(ip);
    const related = findingsByIp.get(ip) ?? [];
    const reasons = [];
    const add = (points, text) => reasons.push({ points, text, counted: true });
    const note = (text) => reasons.push({ points: 0, text, counted: false });

    // --- 1. Detection evidence -------------------------------------------------------------
    const scored = related.filter((f) => !dismissed.has(f.id)).sort(bySeverity);
    const used = new Set();                         // evidence records already counted
    if (scored.length) {
      const [worst, ...others] = scored;
      add(SEVERITY_POINTS[worst.severity], `${KIND_LABELS[worst.kind]} (${worst.severity})`);
      worst.records.forEach((r) => used.add(r));
      let extra = 0;
      for (const f of others) {
        const fresh = f.records.filter((r) => !used.has(r)).length;
        if (fresh === 0) {
          note(`Also ${KIND_LABELS[f.kind]}: built from the same events, so not counted twice`);
        } else if (extra >= EXTRA_FINDING_LIMIT) {
          note(`Also ${KIND_LABELS[f.kind]}: extra findings already at their ${EXTRA_FINDING_LIMIT}-point limit`);
        } else {
          add(EXTRA_FINDING_POINTS, `Also ${KIND_LABELS[f.kind]} (${fresh} separate events)`);
          extra += EXTRA_FINDING_POINTS;
          f.records.forEach((r) => used.add(r));
        }
      }
    }
    for (const f of related.filter((x) => dismissed.has(x.id))) {
      note(`${KIND_LABELS[f.kind]}: marked false positive by an analyst, not counted`);
    }

    // --- 2. Behaviour of the address over the whole log --------------------------------------
    if (stats) {
      const failRatio = stats.fails / stats.total;
      if (stats.total >= 10 && failRatio >= 0.9) add(15, `${Math.round(failRatio * 100)}% of ${stats.total} attempts failed`);
      if (stats.failUsers.size >= 5) {
        const basis = scored.find((f) => BREADTH_KINDS.has(f.kind));
        if (basis) note(`${stats.failUsers.size} different accounts targeted: already the basis of ${KIND_LABELS[basis.kind]}, not counted twice`);
        else add(10, `${stats.failUsers.size} different accounts targeted`);
      }
      const tool = stats.records.find((r) => AUTOMATION_UA.test(r.ua));
      if (tool) add(10, `Automated tool user-agent: ${tool.ua.match(AUTOMATION_UA)[0]}`);
    }

    // --- 3. Threat intelligence (simulated feed) ----------------------------------------------
    const rep = reputation.get(ip);
    let intel = 'pending';
    if (rep?.status === 'ok') {
      intel = 'ok';
      const { score: repScore, tags = [] } = rep.value;
      if (tags.includes('corporate-vpn')) add(-30, 'Threat intel: known corporate VPN');
      else if (repScore >= 80) add(20, `Threat intel: ${repScore}/100 (${tags.join(', ')})`);
      else if (repScore >= 50) add(10, `Threat intel: ${repScore}/100 (${tags.join(', ')})`);
      else if (repScore == null) note('Threat intel: not in feed');
    } else if (rep?.status === 'error') {
      intel = 'error';
      note('Threat intel unavailable, so this score uses log evidence only');
    }

    const raw = reasons.reduce((sum, r) => sum + r.points, 0);
    const score = Math.max(0, Math.min(SCORE_MAX, raw));
    let action = actionFor(score);
    if (allowlist.has(ip)) action = 'Allowlisted';
    if (blocklist.has(ip)) action = 'Blocked';
    if (score === 0 && action !== 'Blocked' && action !== 'Allowlisted') continue;

    rows.push({
      ip, score, raw, capped: raw > SCORE_MAX, floored: raw < 0, action, reasons, intel,
      findings: related, fails: stats?.fails ?? 0, total: stats?.total ?? 0,
    });
  }
  // Deterministic order: score, then ledger total, then failures, then address.
  return rows.sort((a, b) => b.score - a.score || b.raw - a.raw || b.fails - a.fails || (a.ip < b.ip ? -1 : 1));
}

/**
 * Threat-intel coverage of ONE dataset. The reputation cache outlives a load (an address checked
 * yesterday needn't be asked again), so its size says nothing about the data on screen: count only
 * the addresses that are in this dataset.
 * @param addresses iterable of the dataset's addresses (e.g. store.byIp.keys())
 * @param reputation Map ip -> {status:'ok'|'error', …}
 * @returns {checked, failed, unchecked} counts of unique addresses
 */
export function intelCoverage(addresses, reputation) {
  let checked = 0;
  let failed = 0;
  let unchecked = 0;
  for (const ip of new Set(addresses)) {
    const r = reputation.get(ip);
    if (!r) unchecked++;
    else if (r.status === 'ok') checked++;
    else failed++;
  }
  return { checked, failed, unchecked };
}
