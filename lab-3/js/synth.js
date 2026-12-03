/**
 * synth.js — deterministic synthetic sign-in logs for NEXUS//SENTINEL.
 *
 * Shared by tools/generate-logs.mjs (writes the sample files) and by Live mode
 * in the browser (streams new events). All addresses come from the RFC 5737
 * documentation ranges and every account uses example.test, so nothing is real.
 */

/** Small seeded random generator: the same seed always gives the same log. */
export function mulberry32(seed) {
  let a = seed >>> 0;
  return function rand() {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const pick = (rand, arr) => arr[Math.floor(rand() * arr.length)];
const between = (rand, lo, hi) => lo + Math.floor(rand() * (hi - lo + 1));

/** Addresses used by the scripted attacks (kept out of normal traffic). */
export const ATTACKERS = Object.freeze({
  bruteForce: '203.0.113.42',
  spray: '203.0.113.9',
  mfa: '192.0.2.88',
  stuffing: '198.51.100.17',
  probe: '198.51.100.66',
  office: '192.0.2.10',
  liveBurst: '198.51.100.150',
});
const RESERVED = new Set(Object.values(ATTACKERS));

/** Every usable RFC 5737 address except the scripted ones. */
export const POOL = [];
for (const prefix of ['192.0.2.', '198.51.100.', '203.0.113.']) {
  for (let i = 1; i < 255; i++) {
    const ip = prefix + i;
    if (!RESERVED.has(ip)) POOL.push(ip);
  }
}

const LAST = ['doe', 'rivera', 'chen', 'okafor', 'lee', 'patel', 'garcia', 'kim', 'nguyen', 'smith',
  'khan', 'silva', 'muller', 'rossi', 'sato', 'novak', 'haddad', 'mensah', 'larsen', 'costa',
  'ivanova', 'singh', 'tanaka', 'ali', 'moreau', 'fischer', 'obi', 'reyes', 'walsh', 'park'];

const NORMAL_UA = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) Safari/17.6',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile Safari',
  'NEXUS-Mobile/3.2 (Android 15)',
];

export const FIXED_USERS = ['j.doe', 'a.rivera', 'm.chen', 's.okafor', 'k.lee'].map((u) => `${u}@example.test`);
export const SERVICE_USER = 'svc-backup@example.test';

/** A list of unique, made-up account names. The five "story" accounts come first. */
export function makeUsers(n, rand) {
  const users = new Set(FIXED_USERS);
  let guard = 0;
  while (users.size < n && guard++ < n * 50) {
    const initial = String.fromCharCode(97 + Math.floor(rand() * 26));
    const suffix = users.size > 700 ? between(rand, 1, 99) : '';
    users.add(`${initial}.${pick(rand, LAST)}${suffix}@example.test`);
  }
  return [...users];
}

/** Event object -> one log line, e.g.
 *  2026-11-18T16:38:02Z auth.fail user=j.doe@example.test src=198.51.100.17 reason=bad_password ua="python-requests/2.31" */
export function formatLine(e) {
  const parts = [new Date(e.ts).toISOString().replace('.000Z', 'Z'), e.type, `user=${e.user}`];
  if (e.ip) parts.push(`src=${e.ip}`);
  if (e.reason) parts.push(`reason=${e.reason}`);
  if (e.method) parts.push(`method=${e.method}`);
  if (e.policy) parts.push(`policy=${e.policy}`);
  if (e.ua) parts.push(`ua="${e.ua.replace(/"/g, '\\"')}"`);
  return parts.join(' ');
}

/** One normal person signing in: sometimes a typo first, sometimes an MFA push. */
function normalSession(rand, user, ip, ts, out, { typoRate = 0.12, ua } = {}) {
  ua ??= pick(rand, NORMAL_UA);
  if (rand() < typoRate) {
    out.push({ ts, type: 'auth.fail', user, ip, reason: 'bad_password', ua });
    ts += between(rand, 15, 90) * 1000;
  }
  if (rand() < 0.35) {
    out.push({ ts, type: 'mfa.push', user, ip, ua });
    ts += between(rand, 4, 20) * 1000;
    out.push({ ts, type: 'mfa.approve', user, ip, ua });
    ts += 1000;
    out.push({ ts, type: 'auth.ok', user, ip, method: 'password+push', ua });
  } else {
    out.push({ ts, type: 'auth.ok', user, ip, method: rand() < 0.6 ? 'password+totp' : 'password', ua });
  }
}

/** The incidents from Labs 1 and 2, plus two "trick" cases. */
function addScenario(rand, users, at, out) {
  const A = ATTACKERS;

  // E. Morning rush through the office VPN: legitimate, but noisy (many typos from one address).
  users.slice(0, 40).forEach((user, i) =>
    normalSession(rand, user, A.office, at(8, 55) + i * 37_000, out,
      { typoRate: 0.45, ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131 Corp' }));

  // A. Brute force on a service account (no MFA, no lockout), then it gets in.
  for (let i = 0; i < 120; i++) {
    out.push({ ts: at(13, 0) + i * 10_000, type: 'auth.fail', user: SERVICE_USER, ip: A.bruteForce, reason: 'bad_password', ua: 'hydra/9.5' });
  }
  out.push({ ts: at(13, 21, 4), type: 'auth.ok', user: SERVICE_USER, ip: A.bruteForce, method: 'password', ua: 'hydra/9.5' });

  // B. Password spray: one attempt each on 31 accounts over about 22 minutes.
  users.slice(5, 36).forEach((user, i) =>
    out.push({ ts: at(15, 57) + i * 44_000, type: 'auth.fail', user, ip: A.spray, reason: 'bad_password', ua: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/115' }));

  // C. MFA fatigue: three pushes to a.rivera, all denied.
  for (let i = 0; i < 3; i++) {
    const t = at(16, 21) + i * 120_000;
    out.push({ ts: t, type: 'mfa.push', user: 'a.rivera@example.test', ip: A.mfa, ua: 'Mozilla/5.0 (X11; Linux x86_64)' });
    out.push({ ts: t + 20_000, type: 'mfa.deny', user: 'a.rivera@example.test', ip: A.mfa });
  }

  // D. Credential stuffing: 54 attempts on about 40 accounts in 2 minutes, then j.doe is locked.
  const targets = users.slice(0, 40);
  for (let i = 0; i < 54; i++) {
    const user = i < 6 ? 'j.doe@example.test' : targets[(i * 7) % targets.length];
    out.push({ ts: at(16, 36) + Math.floor((i * 120_000) / 54), type: 'auth.fail', user, ip: A.stuffing, reason: 'bad_password', ua: 'python-requests/2.31' });
  }
  out.push({ ts: at(16, 42, 10), type: 'auth.lock', user: 'j.doe@example.test', policy: '5_fail_15_min' });

  // F. A probe that hides HTML in the user-agent. The app must show it as text, never run it.
  for (let i = 0; i < 2; i++) {
    out.push({ ts: at(11, 5, i * 30), type: 'auth.fail', user: 'm.chen@example.test', ip: A.probe, reason: 'bad_password', ua: '<img src=x onerror=alert(1)>' });
  }
}

/** Lines a real log collector might produce by mistake. The parser must survive them. */
export const MALFORMED_LINES = [
  '2026-11-18T10:14:07Z auth.fail user=k.lee@example.test src=198.51.100.300 reason=bad_password',
  '18/11/2026 10:20:00 auth.fail user=k.lee@example.test src=192.0.2.5',
  '2026-11-18T12:02:44Z auth.reset user=s.okafor@example.test src=192.0.2.7',
  '2026-11-18T12:30:00Z auth.ok src=203.0.113.77 method=password',
  '2026-11-18T14:45:1',
  '2026-11-18T15:10:09Z auth.fail user=m.chen@example.test reason=bad_password',
];

/** A full day of logs (08:00–18:00 UTC) as an array of text lines. */
export function generateDay({ seed = 1142, users: userCount = 80, sessions = [1, 3], attacks = true, malformed = true,
  day = Date.UTC(2026, 10, 18) } = {}) {
  const rand = mulberry32(seed);
  const users = makeUsers(userCount, rand);
  const at = (h, m, s = 0) => day + ((h * 60 + m) * 60 + s) * 1000;
  const out = [];
  for (const user of users) {
    const home = pick(rand, POOL);
    const n = between(rand, sessions[0], sessions[1]);
    for (let i = 0; i < n; i++) {
      normalSession(rand, user, rand() < 0.85 ? home : pick(rand, POOL), at(8, 0) + Math.floor(rand() * 10 * 3600) * 1000, out);
    }
  }
  if (attacks) addScenario(rand, users, at, out);
  out.sort((a, b) => a.ts - b.ts);
  const lines = out.map(formatLine);
  if (malformed) for (const bad of MALFORMED_LINES) lines.splice(Math.floor(rand() * lines.length), 0, bad);
  return lines;
}

/** Live mode: each call returns a few new lines that continue after `startTs`.
 *  The 8th tick always starts a small credential-stuffing burst (so a demo shows detection
 *  within about 10 seconds); after that, about 1 tick in 30 starts another. */
export function createLiveFeed(seed, users, startTs) {
  const rand = mulberry32(seed);
  const people = users.length ? users : makeUsers(50, rand);
  let ts = startTs;
  let burst = 0;
  let ticks = 0;
  return function tick() {
    const out = [];
    ticks++;
    ts += between(rand, 2, 8) * 1000;
    if (burst === 0 && (ticks === 8 || rand() < 0.03)) burst = 14;
    if (burst > 0) {
      for (let k = 0; k < 2 && burst > 0; k++, burst--) {
        out.push({ ts: ts + k * 3000, type: 'auth.fail', user: pick(rand, people), ip: ATTACKERS.liveBurst, reason: 'bad_password', ua: 'python-requests/2.31' });
      }
    } else {
      normalSession(rand, pick(rand, people), pick(rand, POOL), ts, out);
    }
    ts = Math.max(ts, out.at(-1).ts);
    return out.map(formatLine);
  };
}
