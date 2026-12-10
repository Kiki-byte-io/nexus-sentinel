/**
 * detect.js — pattern detection over the LogStore.
 *
 * Each detector uses a SLIDING WINDOW (two pointers moving through time-sorted events),
 * so a whole day of logs is scanned once per address or account: O(n), not O(n²).
 */
const MIN = 60_000;
const COMPROMISE_LOOKBACK = 30 * MIN;

export const DEFAULT_CONFIG = Object.freeze({
  windowMin: 5,          // fast window for brute force and credential stuffing
  bruteForceFails: 10,   // failures on ONE account inside windowMin
  stuffingUsers: 8,      // DIFFERENT accounts tried by one address inside windowMin
  sprayWindowMin: 30,    // slow window for password spray
  sprayUsers: 15,        // different accounts inside sprayWindowMin
  sprayMaxPerUser: 2,    // spray = few attempts per account
  // Login rush vs attack (see assessBurst). A burst is benign only if NO attack indicator is present
  // AND enough of the failing users then signed in.
  maxRecoveryRate: 0.2,      // more than 20% of the failing users signed in afterwards
  humanRetryMinSec: 10,      // a success sooner than this after a failure is machine speed
  maxPasswordOnlyShare: 0.5, // more than half of the successes skipped MFA = indicator
  successGraceMin: 5,        // successes up to 5 min after the burst still belong to it
  mfaWindowMin: 10,
  mfaDenies: 3,          // rejected prompts (denied OR ignored) inside mfaWindowMin
  pushTimeoutSec: 60,    // a push not answered within this time counts as ignored
  compromiseFails: 5,    // failures before a success that we treat as a likely compromise
});

/** Allowed range for each setting the user can change. */
export const CONFIG_LIMITS = Object.freeze({
  windowMin: [1, 60],
  bruteForceFails: [3, 500],
  stuffingUsers: [3, 200],
  sprayUsers: [5, 500],
  mfaDenies: [2, 20],
  compromiseFails: [2, 200],
});

export const SEVERITY_RANK = Object.freeze({ critical: 0, high: 1, medium: 2, info: 3 });

/** User-agents of common attack tools and scripting libraries (also used by risk.js). */
export const AUTOMATION_UA = /(python-requests|hydra|curl|sqlmap|go-http-client|nikto)/i;

/** A sign-in "completed MFA" if its method names a second factor. MFA is evidence, never proof. */
const MFA_METHOD = /totp|push|webauthn|sms/i;

export const KIND_LABELS = Object.freeze({
  'likely-compromise': 'Likely compromise',
  'credential-stuffing': 'Credential stuffing',
  'brute-force': 'Brute force',
  'mfa-fatigue': 'MFA fatigue',
  'password-spray': 'Password spray',
  'login-rush': 'Login rush (benign)',
});

/** Clamp user-supplied settings into range. Returns the clean config and readable warnings. */
export function sanitizeConfig(input) {
  const cfg = { ...DEFAULT_CONFIG };
  const warnings = [];
  for (const [key, [lo, hi]] of Object.entries(CONFIG_LIMITS)) {
    if (input?.[key] === undefined || input[key] === '') continue;
    const n = Number(input[key]);
    if (!Number.isFinite(n)) {
      warnings.push(`${key} must be a number; kept ${cfg[key]}`);
      continue;
    }
    cfg[key] = Math.min(hi, Math.max(lo, Math.round(n)));
    if (cfg[key] !== n) warnings.push(`${key} adjusted to ${cfg[key]} (allowed ${lo}–${hi})`);
  }
  return { cfg, warnings };
}

const hhmmss = (ts) => new Date(ts).toISOString().slice(11, 19);

/** Largest number of events inside any window of `windowMs`. */
function densestWindow(events, windowMs) {
  let best = { count: 0, from: 0, to: -1 };
  let lo = 0;
  for (let hi = 0; hi < events.length; hi++) {
    while (events[hi].ts - events[lo].ts > windowMs) lo++;
    if (hi - lo + 1 > best.count) best = { count: hi - lo + 1, from: lo, to: hi };
  }
  return best;
}

/** Largest number of DIFFERENT keys (e.g. accounts) inside any window. A Map counts keys in the window. */
function densestDistinct(events, windowMs, keyOf) {
  const inWindow = new Map();
  let best = { distinct: 0, from: 0, to: -1 };
  let lo = 0;
  for (let hi = 0; hi < events.length; hi++) {
    const k = keyOf(events[hi]);
    inWindow.set(k, (inWindow.get(k) ?? 0) + 1);
    while (events[hi].ts - events[lo].ts > windowMs) {
      const old = keyOf(events[lo]);
      const left = inWindow.get(old) - 1;
      if (left) inWindow.set(old, left);
      else inWindow.delete(old);
      lo++;
    }
    if (inWindow.size > best.distinct) best = { distinct: inWindow.size, from: lo, to: hi };
  }
  // Include every remaining event that still fits in that window (repeat attempts count too).
  while (best.to + 1 < events.length && events[best.to + 1].ts - events[best.from].ts <= windowMs) best.to++;
  return best;
}

function makeFinding(kind, severity, subject, records, explanation) {
  return {
    id: `${kind}:${subject.ip ?? ''}:${subject.user ?? ''}`,
    kind,
    severity,
    ip: subject.ip ?? null,
    user: subject.user ?? null,
    start: records[0].ts,
    end: records.at(-1).ts,
    count: records.length,
    ips: new Set(records.map((r) => r.ip).filter(Boolean)),
    accounts: new Set(records.map((r) => r.user)),
    successAccounts: new Set(),   // filled in by detectors that check for successful sign-ins
    records,
    explanation,
  };
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

/**
 * Look at everything one address did during a many-account burst (plus a short grace period)
 * and separate four things that must not be confused:
 *   - a successful authentication          (auth.ok)
 *   - MFA completion                       (the success's method names a second factor)
 *   - suspicious patterns                  (the attack indicators below)
 *   - confirmed compromise                 (never claimed: logs alone can't prove it)
 * Deterministic: the same records and settings always give the same answer.
 */
function assessBurst(ipStats, failures, cfg) {
  const start = failures[0].ts;
  const end = failures.at(-1).ts + cfg.successGraceMin * MIN;
  const targeted = new Set(failures.map((r) => r.user));
  const lastFail = new Map();            // account -> time of its latest failure so far
  const successes = [];
  const recovered = new Set();           // failed first, then signed in
  const firstTry = new Set();            // signed in with no failure from here in the burst
  let fastestRetryMs = Infinity;
  let tool = null;

  for (const r of ipStats.records) {
    if (r.ts < start || r.ts > end) continue;
    if (!tool && AUTOMATION_UA.test(r.ua)) tool = r.ua.match(AUTOMATION_UA)[0];
    if (r.type === 'auth.fail') {
      lastFail.set(r.user, r.ts);
    } else if (r.type === 'auth.ok') {
      successes.push(r);
      if (lastFail.has(r.user)) {
        recovered.add(r.user);
        fastestRetryMs = Math.min(fastestRetryMs, r.ts - lastFail.get(r.user));
      } else {
        firstTry.add(r.user);
      }
    }
  }

  const withoutMfa = successes.filter((r) => !MFA_METHOD.test(r.method ?? ''));
  const indicators = [];
  if (tool) indicators.push(`automated tool user-agent (${tool})`);
  if (fastestRetryMs < cfg.humanRetryMinSec * 1000) {
    indicators.push(`a sign-in succeeded ${Math.round(fastestRetryMs / 1000)} s after a failure, faster than a person retyping a password`);
  }
  if (successes.length && withoutMfa.length / successes.length > cfg.maxPasswordOnlyShare) {
    indicators.push(`${withoutMfa.length} of ${successes.length} successful sign-ins skipped MFA`);
  }
  const recoveredTargets = [...recovered].filter((u) => targeted.has(u)).length;
  return {
    successes,
    successAccounts: new Set(successes.map((r) => r.user)),
    recovered,
    firstTry,
    withoutMfa,
    fastestRetryMs,
    indicators,
    recoveredTargets,
    benign: indicators.length === 0 && recoveredTargets / targeted.size > cfg.maxRecoveryRate,
  };
}

/**
 * Walk one account's events in time order and sort its MFA prompts into outcomes.
 *   denied   = an mfa.deny
 *   ignored  = a push with no answer before the next push, or within `timeoutMs`
 *   approved = an mfa.approve
 * A push still waiting at the very end of the log is neither (it may be answered later).
 */
function classifyPrompts(records, logEnd, timeoutMs) {
  const rejected = [];
  const approvals = [];
  let waiting = null;                                    // the push not yet answered
  for (const r of records) {
    if (waiting && r.ts - waiting.ts > timeoutMs) {      // timed out before this event
      rejected.push(waiting);
      waiting = null;
    }
    if (r.type === 'mfa.push') {
      if (waiting) rejected.push(waiting);               // superseded by a new prompt
      waiting = r;
    } else if (r.type === 'mfa.deny') {
      rejected.push(r);
      waiting = null;
    } else if (r.type === 'mfa.approve') {
      approvals.push(r);
      waiting = null;
    }
  }
  if (waiting && logEnd - waiting.ts > timeoutMs) rejected.push(waiting);
  return { rejected, approvals };
}

const failuresOf = (records) => records.filter((r) => r.type === 'auth.fail');

/** Run every detector. Returns real findings and "suppressed" look-alikes (with the reason). */
export function detectAll(store, cfg = DEFAULT_CONFIG) {
  const findings = [];
  const suppressed = [];
  const fastMs = cfg.windowMin * MIN;

  // 1. Brute force: many failures on ONE account in a short window.
  for (const u of store.byUser.values()) {
    if (u.fails < cfg.bruteForceFails) continue;
    const fails = failuresOf(u.records);
    const w = densestWindow(fails, fastMs);
    if (w.count >= cfg.bruteForceFails) {
      findings.push(makeFinding('brute-force', 'high', { user: u.user }, fails.slice(w.from, w.to + 1),
        `${w.count} failed sign-ins on one account within ${cfg.windowMin} min.`));
    }
  }

  // 2 + 3. Many accounts from ONE address: credential stuffing (fast) or password spray (slow).
  //    A busy office at 09:00 looks the same: many people mistype a password from one VPN address.
  //    assessBurst() decides. It is "benign" only if there is no attack indicator AND most failing
  //    users then signed in. Any success during a real attack raises it to critical.
  const handled = new Set();
  const classify = (s, slice, distinct, attackKind, severity, attackText) => {
    handled.add(s.ip);
    const a = assessBurst(s, slice, cfg);
    if (a.benign) {
      const mfaShare = Math.round(100 * (1 - a.withoutMfa.length / a.successes.length));
      suppressed.push(makeFinding('login-rush', 'info', { ip: s.ip }, slice,
        `Looks like ${KIND_LABELS[attackKind].toLowerCase()} (${distinct} accounts), but matches a normal login rush: `
        + `${a.recoveredTargets} of ${distinct} users signed in after their failed attempt, no automated tools, `
        + `the fastest recovery took ${Math.round(a.fastestRetryMs / 1000)} s, and ${mfaShare}% of sign-ins completed MFA. `
        + 'This is a judgement from these rules, not proof: review it if this address is unexpected.'));
      return;
    }
    let outcome = 'No account signed in from this address during the attack.';
    let level = severity;
    if (a.successes.length) {
      outcome = `${plural(a.successAccounts.size, 'account')} signed in from this address during the attack `
        + `(${a.recovered.size} after a failed attempt, ${a.firstTry.size} on the first try; `
        + `${a.withoutMfa.length} without MFA): ${[...a.successAccounts].join(', ')}. `
        + 'Possible account takeover: verify these sign-ins with the account owners.';
      if (a.indicators.length) level = 'critical';
    }
    const why = a.indicators.length ? ` Attack indicators: ${a.indicators.join('; ')}.` : '';
    const evidence = [...slice, ...a.successes].sort((x, y) => x.ts - y.ts);
    const finding = makeFinding(attackKind, level, { ip: s.ip }, evidence, `${attackText} ${outcome}${why}`);
    finding.successAccounts = a.successAccounts;
    findings.push(finding);
  };

  for (const s of store.byIp.values()) {                              // stuffing: fast window
    if (s.failUsers.size < cfg.stuffingUsers) continue;
    const fails = failuresOf(s.records);
    const w = densestDistinct(fails, fastMs, (r) => r.user);
    if (w.distinct < cfg.stuffingUsers) continue;
    const slice = fails.slice(w.from, w.to + 1);
    classify(s, slice, w.distinct, 'credential-stuffing', 'high',
      `${slice.length} attempts against ${w.distinct} different accounts from one address within ${cfg.windowMin} min.`);
  }

  for (const s of store.byIp.values()) {                              // spray: slow window, few tries each
    if (handled.has(s.ip) || s.failUsers.size < cfg.sprayUsers) continue;
    const fails = failuresOf(s.records);
    const w = densestDistinct(fails, cfg.sprayWindowMin * MIN, (r) => r.user);
    if (w.distinct < cfg.sprayUsers) continue;
    const slice = fails.slice(w.from, w.to + 1);
    const perUser = slice.length / w.distinct;
    if (perUser > cfg.sprayMaxPerUser) continue;
    classify(s, slice, w.distinct, 'password-spray', 'medium',
      `Low-and-slow: ${w.distinct} accounts tried ${perUser === 1 ? 'once' : `${perUser.toFixed(1)} times`} each within ${cfg.sprayWindowMin} min.`);
  }

  // 4. MFA fatigue ("push bombing"): prompts the user REJECTED or IGNORED, many in a short window.
  //    A push is only sent after a correct password, so the password is probably known.
  //    If a prompt is then APPROVED, the attacker may be in (the user may approve just to stop
  //    the prompts): raised to critical. Still "may": the logs can't tell who pressed Approve.
  const logEnd = store.records.at(-1)?.ts ?? 0;
  for (const u of store.byUser.values()) {
    const prompts = u.records.filter((r) => r.type === 'mfa.push').length;
    if (prompts + u.mfaDenies < cfg.mfaDenies) continue;              // quick skip: can't reach the threshold
    const { rejected, approvals } = classifyPrompts(u.records, logEnd, cfg.pushTimeoutSec * 1000);
    const w = densestWindow(rejected, cfg.mfaWindowMin * MIN);
    if (w.count < cfg.mfaDenies) continue;
    const burst = rejected.slice(w.from, w.to + 1);
    const denied = burst.filter((r) => r.type === 'mfa.deny').length;
    const ignored = burst.length - denied;
    const approval = approvals.find((r) => r.ts > burst[0].ts && r.ts - burst.at(-1).ts <= cfg.mfaWindowMin * MIN);
    let text = `${burst.length} MFA prompts rejected within ${cfg.mfaWindowMin} min (${denied} denied, ${ignored} ignored). `
      + 'A prompt is only sent after a correct password, so the password is probably known to an attacker.';
    if (approval) {
      text += ` Then a prompt was APPROVED at ${hhmmss(approval.ts)}${approval.ip ? ` from ${approval.ip}` : ''}: `
        + 'the attacker may have got in, if the user approved just to stop the prompts. '
        + 'Ask the user whether they approved it, and end the session if not.';
    }
    findings.push(makeFinding('mfa-fatigue', approval ? 'critical' : 'high', { user: u.user },
      approval ? [...burst, approval] : burst, text));
  }

  // 5. Likely compromise: many failures, then a SUCCESS, same address and account.
  for (const s of store.byIp.values()) {
    if (!s.oks || s.fails < cfg.compromiseFails) continue;
    const failsByUser = new Map();
    for (const r of s.records) {
      if (r.type === 'auth.fail') {
        if (!failsByUser.has(r.user)) failsByUser.set(r.user, []);
        failsByUser.get(r.user).push(r);
      } else if (r.type === 'auth.ok') {
        const prior = (failsByUser.get(r.user) ?? []).filter((f) => r.ts - f.ts <= COMPROMISE_LOOKBACK);
        if (prior.length >= cfg.compromiseFails) {
          findings.push(makeFinding('likely-compromise', 'critical', { ip: s.ip, user: r.user }, [...prior, r],
            `${prior.length} failed attempts on ${r.user} from this address, then a successful sign-in at ${hhmmss(r.ts)}. `
            + 'This strongly suggests the password was guessed, but logs alone cannot prove it. '
            + 'Reset the password and end its sessions while the owner verifies the sign-in.'));
          failsByUser.delete(r.user);
        }
      }
    }
  }

  // Deterministic order: severity, then time, then id (so equal findings never swap places).
  const bySeverityThenTime = (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.start - b.start
    || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  return { findings: findings.sort(bySeverityThenTime), suppressed };
}

/** The settings the analyst can change, with the short codes used in the one-line summary. */
export const CONFIG_ABBR = Object.freeze([
  ['windowMin', 'WINDOW', 'm'], ['bruteForceFails', 'BF', ''], ['stuffingUsers', 'ST', ''],
  ['sprayUsers', 'SP', ''], ['mfaDenies', 'MFA', ''], ['compromiseFails', 'CP', ''],
]);

/** One-line summary of the thresholds, marking each one that differs from the default:
 *  [{key, code, text: '5m', changed: false}, …] */
export function summariseConfig(cfg) {
  return CONFIG_ABBR.map(([key, code, unit]) => ({
    key, code, text: `${cfg[key]}${unit}`, changed: cfg[key] !== DEFAULT_CONFIG[key],
  }));
}
