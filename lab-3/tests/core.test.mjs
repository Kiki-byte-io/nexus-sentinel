// Run: npm.cmd test   (Node's built-in test runner, no dependencies)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseLine, ParseError } from '../js/parser.js';
import { LogStore } from '../js/store.js';
import { detectAll, sanitizeConfig, DEFAULT_CONFIG } from '../js/detect.js';
import { scoreIps } from '../js/risk.js';
import { parseQuery, matches, filterRecords } from '../js/query.js';
import { parseTextAsync, withTimeout, TimeoutError, validateFile, sleep } from '../js/async.js';
import { generateDay, MALFORMED_LINES, ATTACKERS, SERVICE_USER } from '../js/synth.js';

const loadDay = async () => {
  const store = new LogStore();
  await parseTextAsync(generateDay().join('\n'), store);
  return store;
};

test('parser reads a valid line, including an escaped quote in the user-agent', () => {
  const rec = parseLine('2026-11-18T16:38:02Z auth.fail user=J.Doe@example.test src=198.51.100.17 reason=bad_password ua="say \\"hi\\""', 7);
  assert.equal(rec.type, 'auth.fail');
  assert.equal(rec.user, 'j.doe@example.test');
  assert.equal(rec.ip, '198.51.100.17');
  assert.equal(rec.ua, 'say "hi"');
  assert.equal(rec.line, 7);
});

test('parser skips blank and comment lines', () => {
  assert.equal(parseLine('   ', 1), null);
  assert.equal(parseLine('# header', 2), null);
});

test('parser rejects every malformed sample line with a ParseError', () => {
  for (const line of MALFORMED_LINES) assert.throws(() => parseLine(line, 1), ParseError, line);
});

test('store indexes by IP and account, and re-sorts out-of-order events', () => {
  const s = new LogStore();
  s.add(parseLine('2026-11-18T10:00:05Z auth.ok user=a@example.test src=192.0.2.1', 1));
  s.add(parseLine('2026-11-18T10:00:01Z auth.fail user=b@example.test src=192.0.2.1', 2));
  assert.equal(s.sorted, false);
  s.ensureSorted();
  assert.equal(s.records[0].user, 'b@example.test');
  assert.equal(s.byIp.get('192.0.2.1').users.size, 2);
  assert.equal(s.byIp.get('192.0.2.1').fails, 1);
  assert.equal(s.byUser.get('a@example.test').oks, 1);
});

test('sample day: malformed lines are counted, not fatal', async () => {
  const store = await loadDay();
  assert.equal(store.malformedCount, MALFORMED_LINES.length);
  assert.ok(store.records.length > 500);
});

test('sample day: every scripted attack is detected', async () => {
  const { findings } = detectAll(await loadDay());
  const has = (kind, pred) => findings.some((f) => f.kind === kind && pred(f));
  assert.ok(has('likely-compromise', (f) => f.ip === ATTACKERS.bruteForce && f.user === SERVICE_USER), 'compromise');
  assert.ok(has('brute-force', (f) => f.user === SERVICE_USER), 'brute force');
  assert.ok(has('credential-stuffing', (f) => f.ip === ATTACKERS.stuffing && f.accounts.size >= 30), 'stuffing');
  assert.ok(has('password-spray', (f) => f.ip === ATTACKERS.spray && f.accounts.size >= 15), 'spray');
  assert.ok(has('mfa-fatigue', (f) => f.user === 'a.rivera@example.test'), 'mfa fatigue');
  assert.equal(findings[0].severity, 'critical', 'critical first');
});

test('sample day: office login rush is NOT reported as a spray, and the probe is not flagged', async () => {
  const { findings, suppressed } = detectAll(await loadDay());
  assert.ok(!findings.some((f) => f.ip === ATTACKERS.office), 'office not a finding');
  assert.ok(suppressed.some((f) => f.kind === 'login-rush' && f.ip === ATTACKERS.office), 'office explained as rush');
  assert.ok(!findings.some((f) => f.ips.has(ATTACKERS.probe)), 'two failures is not an attack');
});

test('risk: attackers rank above everything; intel outage is explained; allowlist wins', async () => {
  const store = await loadDay();
  const { findings } = detectAll(store);
  const rows = scoreIps(store, findings);
  assert.ok([ATTACKERS.bruteForce, ATTACKERS.stuffing].includes(rows[0].ip));
  assert.equal(rows[0].action, 'Block');

  const outage = new Map([[ATTACKERS.stuffing, { status: 'error', reason: 'down' }]]);
  const r = scoreIps(store, findings, { reputation: outage }).find((x) => x.ip === ATTACKERS.stuffing);
  assert.equal(r.intel, 'error');
  assert.ok(r.reasons.some((x) => /unavailable/.test(x.text)));

  const allowed = scoreIps(store, findings, { allowlist: new Set([ATTACKERS.stuffing]) }).find((x) => x.ip === ATTACKERS.stuffing);
  assert.equal(allowed.action, 'Allowlisted');
});

test('risk: corporate VPN reputation pulls the office address out of the queue', async () => {
  const store = await loadDay();
  const { findings } = detectAll(store);
  const rep = new Map([[ATTACKERS.office, { status: 'ok', value: { score: 0, tags: ['corporate-vpn'] } }]]);
  assert.ok(!scoreIps(store, findings, { reputation: rep }).some((x) => x.ip === ATTACKERS.office));
});

test('lower thresholds find more; settings are clamped', async () => {
  const store = await loadDay();
  const strict = detectAll(store).findings.length;
  const loose = detectAll(store, { ...DEFAULT_CONFIG, stuffingUsers: 3, bruteForceFails: 3 }).findings.length;
  assert.ok(loose >= strict);
  const { cfg, warnings } = sanitizeConfig({ windowMin: 999, stuffingUsers: 'abc' });
  assert.equal(cfg.windowMin, 60);
  assert.equal(cfg.stuffingUsers, DEFAULT_CONFIG.stuffingUsers);
  assert.equal(warnings.length, 2);
});

test('query language: fields, prefixes and helpful errors', () => {
  const rec = { user: 'a.rivera@example.test', ip: '192.0.2.88', type: 'mfa.deny', reason: null, ua: '' };
  assert.ok(matches(rec, parseQuery('ip:192.0.2.88 type:deny')));
  assert.ok(matches(rec, parseQuery('ip:192.0.2.')));
  assert.ok(!matches(rec, parseQuery('ip:192.0.2.8')));
  assert.equal(parseQuery('colour:red').errors.length, 1);
  assert.equal(parseQuery('type:banana').errors.length, 1);
  assert.equal(parseQuery('ip:').errors.length, 1);
});

test('async helpers: timeout, cancel, file validation', async () => {
  await assert.rejects(withTimeout(sleep(200), 20, 'slow'), TimeoutError);
  const ctrl = new AbortController();
  ctrl.abort(new DOMException('Cancelled', 'AbortError'));
  await assert.rejects(parseTextAsync('a\nb', new LogStore(), { signal: ctrl.signal }), { name: 'AbortError' });
  assert.match(validateFile({ name: 'x.png', size: 10 }), /not a \.log/);
  assert.match(validateFile({ name: 'x.log', size: 0 }), /empty/);
  assert.match(validateFile({ name: 'x.log', size: 20 * 1024 * 1024 }), /limit/);
  assert.equal(validateFile({ name: 'x.LOG', size: 10 }), null);
});

/* =====================================================================
   Phase 1 regression tests — one per confirmed audit defect (2026-12-03)
   ===================================================================== */
const T0 = Date.UTC(2026, 10, 18, 12, 0, 0);
const at = (sec) => new Date(T0 + sec * 1000).toISOString().replace('.000Z', 'Z');
const ev = (sec, type, user, ip, extra = '') => `${at(sec)} ${type} user=${user}@example.test src=${ip} ${extra}`.trim();
const storeOf = (lines) => {
  const s = new LogStore();
  lines.forEach((l, i) => s.add(parseLine(l, i + 1)));
  s.ensureSorted();
  return s;
};
const BOT = 'ua="python-requests/2.31"';
const BROWSER = 'ua="Mozilla/5.0 (Windows NT 10.0) Chrome/131"';

// Scenario A (audit defect A): a bot tries 12 accounts; 4 fall to a second password 5 s later.
const scenarioA = (ua = BOT, method = 'password') => {
  const lines = [];
  for (let i = 0; i < 12; i++) {
    lines.push(ev(i * 10, 'auth.fail', `a${i}`, '203.0.113.200', `reason=bad_password ${ua}`));
    if (i < 4) lines.push(ev(i * 10 + 5, 'auth.ok', `a${i}`, '203.0.113.200', `method=${method} ${ua}`));
  }
  return storeOf(lines);
};
// Scenario B (audit defect B): 12 failures, then 3 DIFFERENT accounts succeed on the first try.
const scenarioB = () => {
  const lines = [];
  for (let i = 0; i < 12; i++) lines.push(ev(i * 10, 'auth.fail', `b${i}`, '203.0.113.201', `reason=bad_password ${BOT}`));
  for (let i = 0; i < 3; i++) lines.push(ev(130 + i * 5, 'auth.ok', `c${i}`, '203.0.113.201', `method=password ${BOT}`));
  return storeOf(lines);
};

// ---------- P0-1: a login rush must not hide an attack ----------
test('P0-1: automated stuffing with successful retries is NOT a login rush', () => {
  const { findings, suppressed } = detectAll(scenarioA());
  assert.ok(!suppressed.some((f) => f.ip === '203.0.113.200'));
  const f = findings.find((x) => x.kind === 'credential-stuffing' && x.ip === '203.0.113.200');
  assert.equal(f?.severity, 'critical');
  assert.match(f.explanation, /automated tool/);
});

test('P0-1: machine-speed retries are an attack indicator even from a normal browser with MFA', () => {
  const { findings, suppressed } = detectAll(scenarioA(BROWSER, 'password+totp'));
  assert.ok(!suppressed.some((f) => f.ip === '203.0.113.200'));
  assert.match(findings.find((x) => x.ip === '203.0.113.200').explanation, /faster than a person/);
});

test('P0-1: the office rush stays benign, and says which checks it passed and that it is not proof', async () => {
  const { suppressed } = detectAll(await loadDay());
  const rush = suppressed.find((f) => f.ip === ATTACKERS.office);
  assert.ok(rush);
  assert.match(rush.explanation, /no automated tools/i);
  assert.match(rush.explanation, /MFA/);
  assert.match(rush.explanation, /not proof/);
});

test('P0-1: a successful sign-in is never reported as a confirmed compromise', async () => {
  for (const s of [scenarioA(), scenarioB(), await loadDay()]) {
    for (const f of detectAll(s).findings) {
      assert.doesNotMatch(f.explanation, /\b(is|as) compromised\b|confirmed/i, f.id);
    }
  }
});

// ---------- P0-2: successes during an attack must be counted ----------
test('P0-2: first-try successes during stuffing are reported and raise severity', () => {
  const f = detectAll(scenarioB()).findings.find((x) => x.ip === '203.0.113.201');
  assert.equal(f.severity, 'critical');
  assert.equal(f.successAccounts.size, 3);
  assert.match(f.explanation, /3 accounts signed in/);
  assert.match(f.explanation, /3 on the first try/);
  assert.equal(f.count, 15);   // 12 failures + 3 successes are all evidence
  assert.equal(f.records.filter((r) => r.type === 'auth.ok').length, 3);
});

test('P0-2: stuffing with no success stays high and says so (sample day)', async () => {
  const f = detectAll(await loadDay()).findings.find((x) => x.kind === 'credential-stuffing');
  assert.equal(f.severity, 'high');
  assert.equal(f.successAccounts.size, 0);
  assert.match(f.explanation, /No account signed in/);
});

// ---------- P0-3: "Show these N events" shows exactly N ----------
test("P0-3: evidence filter returns exactly each finding's records", async () => {
  const store = await loadDay();
  const { findings, suppressed } = detectAll(store);
  for (const f of [...findings, ...suppressed]) {
    const rows = filterRecords(store.records, { evidence: new Set(f.records) });
    assert.equal(rows.length, f.count, f.id);
    assert.ok(rows.every((r) => f.records.includes(r)), f.id);
  }
});

test('P0-3: MFA-fatigue evidence is the 3 denials, not the pushes around them', async () => {
  const store = await loadDay();
  const f = detectAll(store).findings.find((x) => x.kind === 'mfa-fatigue');
  const rows = filterRecords(store.records, { evidence: new Set(f.records) });
  assert.deepEqual(rows.map((r) => r.type), ['mfa.deny', 'mfa.deny', 'mfa.deny']);
});

// ---------- Confirmed but scheduled for Phase 2 (reported as TODO, not failures) ----------
test('D: score ledger shows the uncapped total and the cap', { todo: 'Phase 2 · P1-1' });
test('E: ignored MFA pushes and push-flood-then-approve are detected', { todo: 'Phase 2 · P1-2' });
