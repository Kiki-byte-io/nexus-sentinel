/**
 * risk.js — the "intelligent enhancement": an explainable triage queue.
 *
 * Every suspicious address gets a 0–100 score built from named reasons, so an
 * analyst can see WHY it's ranked where it is, not just a number. Threat intel is
 * optional: if the lookup fails, the score says so instead of silently changing.
 */
import { SEVERITY_RANK, KIND_LABELS, AUTOMATION_UA } from './detect.js';

const SEVERITY_POINTS = { critical: 60, high: 40, medium: 20, info: 0 };

export function actionFor(score) {
  if (score >= 70) return 'Block';
  if (score >= 40) return 'Rate-limit';
  return 'Watch';
}

/**
 * @param store      LogStore
 * @param findings   from detectAll()
 * @param options.reputation Map ip -> {status:'ok', value} | {status:'error', reason}
 * @param options.allowlist  Set of addresses never auto-blocked (e.g. office VPN)
 * @param options.blocklist  Set of addresses the analyst already blocked
 */
export function scoreIps(store, findings, { reputation = new Map(), allowlist = new Set(), blocklist = new Set() } = {}) {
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
    let score = 0;
    const add = (points, text) => {
      score += points;
      reasons.push({ points, text });
    };

    if (related.length) {
      const worst = [...related].sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity])[0];
      add(SEVERITY_POINTS[worst.severity], `${KIND_LABELS[worst.kind]} (${worst.severity})`);
      const otherKinds = new Set(related.map((f) => f.kind));
      otherKinds.delete(worst.kind);
      if (otherKinds.size) add(Math.min(20, 10 * otherKinds.size), `Also: ${[...otherKinds].map((k) => KIND_LABELS[k]).join(', ')}`);
    }

    if (stats) {
      const failRatio = stats.fails / stats.total;
      if (stats.total >= 10 && failRatio >= 0.9) add(15, `${Math.round(failRatio * 100)}% of ${stats.total} attempts failed`);
      if (stats.failUsers.size >= 5) add(10, `${stats.failUsers.size} different accounts targeted`);
      const tool = stats.records.find((r) => AUTOMATION_UA.test(r.ua));
      if (tool) add(10, `Automated tool user-agent: ${tool.ua.match(AUTOMATION_UA)[0]}`);
    }

    const rep = reputation.get(ip);
    let intel = 'pending';
    if (rep?.status === 'ok') {
      intel = 'ok';
      const { score: repScore, tags = [] } = rep.value;
      if (tags.includes('corporate-vpn')) add(-30, 'Threat intel: known corporate VPN');
      else if (repScore >= 80) add(20, `Threat intel: ${repScore}/100 (${tags.join(', ')})`);
      else if (repScore >= 50) add(10, `Threat intel: ${repScore}/100 (${tags.join(', ')})`);
      else if (repScore == null) reasons.push({ points: 0, text: 'Threat intel: not in feed' });
    } else if (rep?.status === 'error') {
      intel = 'error';
      reasons.push({ points: 0, text: 'Threat intel unavailable, so this score uses log evidence only' });
    }

    score = Math.max(0, Math.min(100, score));
    let action = actionFor(score);
    if (allowlist.has(ip)) action = 'Allowlisted';
    if (blocklist.has(ip)) action = 'Blocked';
    if (score === 0 && action !== 'Blocked' && action !== 'Allowlisted') continue;

    rows.push({ ip, score, action, reasons, intel, findings: related, fails: stats?.fails ?? 0, total: stats?.total ?? 0 });
  }
  return rows.sort((a, b) => b.score - a.score || b.fails - a.fails);
}
