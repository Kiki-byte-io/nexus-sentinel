// Run: npm.cmd test   (Node's built-in test runner, no dependencies)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseLine, ParseError, REJECT_REASONS } from '../js/parser.js';
import { LogStore } from '../js/store.js';
import { detectAll, sanitizeConfig, DEFAULT_CONFIG, summariseConfig } from '../js/detect.js';
import { scoreIps, intelCoverage } from '../js/risk.js';
import { parseQuery, matches, filterRecords, paginate } from '../js/query.js';
import { InvestigationLog, MAX_NOTE } from '../js/investigations.js';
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

/* =====================================================================
   Phase 2 regression tests (2026-12-03)
   ===================================================================== */
const intelFor = (ip, score, tags) => new Map([[ip, { status: 'ok', value: { score, tags } }]]);

// ---------- P1-1 (audit defect D): honest score ledger ----------
test('D: ledger total = sum of its reasons; the cap is reported, not hidden', async () => {
  const store = await loadDay();
  const { findings } = detectAll(store);
  const row = scoreIps(store, findings, { reputation: intelFor(ATTACKERS.bruteForce, 94, ['brute-force']) })
    .find((r) => r.ip === ATTACKERS.bruteForce);
  assert.equal(row.raw, row.reasons.reduce((sum, r) => sum + r.points, 0));
  assert.equal(row.raw, 105);   // 60 compromise + 15 fail ratio + 10 tool + 20 intel
  assert.equal(row.score, 100);
  assert.equal(row.capped, true);
});

test('D: the same events are never counted twice (brute force inside the compromise; breadth of stuffing)', async () => {
  const store = await loadDay();
  const { findings } = detectAll(store);
  const rows = scoreIps(store, findings);
  const bf = rows.find((r) => r.ip === ATTACKERS.bruteForce).reasons.find((r) => /Brute force/.test(r.text));
  assert.equal(bf.points, 0);
  assert.match(bf.text, /same events/);
  const breadth = rows.find((r) => r.ip === ATTACKERS.stuffing).reasons.find((r) => /accounts targeted/.test(r.text));
  assert.equal(breadth.points, 0);
  assert.match(breadth.text, /not counted twice/);
});

test('D: scores and order are deterministic', async () => {
  const store = await loadDay();
  const { findings } = detectAll(store);
  const view = () => scoreIps(store, findings).map((r) => [r.ip, r.score, r.raw, r.reasons.map((x) => `${x.points}:${x.text}`)]);
  assert.deepEqual(view(), view());
  assert.deepEqual(detectAll(store).findings.map((f) => f.id), findings.map((f) => f.id));
});

test('P1-5: a finding marked false positive stops counting, and the ledger says so', async () => {
  const store = await loadDay();
  const { findings } = detectAll(store);
  const compromise = findings.find((f) => f.kind === 'likely-compromise');
  const before = scoreIps(store, findings).find((r) => r.ip === ATTACKERS.bruteForce);
  const after = scoreIps(store, findings, { dismissed: new Set([compromise.id]) }).find((r) => r.ip === ATTACKERS.bruteForce);
  assert.ok(after.raw < before.raw);
  assert.match(after.reasons[0].text, /Brute force \(high\)/);   // the next finding now leads
  assert.ok(after.reasons.some((r) => /false positive/.test(r.text) && r.points === 0));
});

// ---------- P1-2 (audit defect E): MFA fatigue ----------
test('E: prompts that are ignored (never answered) are detected', () => {
  const lines = [];
  for (let i = 0; i < 6; i++) lines.push(ev(i * 30, 'mfa.push', 'p', '192.0.2.201'));
  const f = detectAll(storeOf(lines)).findings.find((x) => x.kind === 'mfa-fatigue');
  assert.equal(f?.severity, 'high');
  assert.match(f.explanation, /0 denied, 5 ignored/);   // the 6th is still waiting at the end of the log
});

test('E: a push flood followed by an approval is critical, but never called confirmed', () => {
  const lines = [];
  for (let i = 0; i < 3; i++) {
    lines.push(ev(i * 40, 'mfa.push', 'q', '192.0.2.202'));
    lines.push(ev(i * 40 + 10, 'mfa.deny', 'q', '192.0.2.202'));
  }
  lines.push(ev(130, 'mfa.push', 'q', '192.0.2.202'), ev(140, 'mfa.approve', 'q', '192.0.2.202'), ev(141, 'auth.ok', 'q', '192.0.2.202', 'method=password+push'));
  const f = detectAll(storeOf(lines)).findings.find((x) => x.kind === 'mfa-fatigue');
  assert.equal(f.severity, 'critical');
  assert.match(f.explanation, /APPROVED/);
  assert.doesNotMatch(f.explanation, /confirmed|is compromised/i);
  assert.equal(f.records.at(-1).type, 'mfa.approve');
});

test('E: normal MFA use (push then approve) is not flagged', async () => {
  const { findings } = detectAll(await loadDay());
  assert.equal(findings.filter((f) => f.kind === 'mfa-fatigue').length, 1);   // only the scripted a.rivera attack
});

// ---------- P1-3: data model ----------
test('P1-3: reason, method and policy are separate fields', () => {
  const ok = parseLine('2026-11-18T10:00:00Z auth.ok user=a@example.test src=192.0.2.1 method=password+totp', 1);
  const lock = parseLine('2026-11-18T10:00:00Z auth.lock user=a@example.test policy=lockout_10_fails', 2);
  const fail = parseLine('2026-11-18T10:00:00Z auth.fail user=a@example.test src=192.0.2.1 reason=bad_password', 3);
  assert.deepEqual([ok.reason, ok.method, ok.policy], [null, 'password+totp', null]);
  assert.deepEqual([lock.reason, lock.method, lock.policy], [null, null, 'lockout_10_fails']);
  assert.deepEqual([fail.reason, fail.method, fail.policy], ['bad_password', null, null]);
  assert.ok(matches(ok, parseQuery('method:totp')));
  assert.ok(!matches(fail, parseQuery('method:totp')));
});

test('P1-7: every rejected line has a reason code, and every input line is accounted for', async () => {
  const codes = MALFORMED_LINES.map((l) => { try { parseLine(l, 1); return 'accepted'; } catch (e) { return e.code; } });
  assert.ok(codes.every((c) => REJECT_REASONS.has(c)), codes.join());
  const store = await loadDay();
  assert.equal([...store.rejectCounts.values()].reduce((a, b) => a + b, 0), store.malformedCount);
  assert.equal(store.records.length + store.malformedCount + store.ignoredLines, store.linesRead);
});

// ---------- P1-5: investigation records ----------
test('P1-5: investigation log creates, updates, deletes and validates records', () => {
  const log = new InvestigationLog();
  assert.equal(log.get('x').status, 'open');
  log.setStatus('x', 'acknowledged', 1);
  log.setNote('x', '  called the user  ', 2);
  assert.deepEqual(log.get('x'), { status: 'acknowledged', note: 'called the user', updated: 2 });
  log.setStatus('y', 'false-positive', 3);
  assert.deepEqual([...log.dismissed()], ['y']);
  log.setStatus('y', 'open', 4);
  assert.equal(log.size, 1);                                       // open + no note = deleted
  assert.throws(() => log.setStatus('x', 'banana'), RangeError);
  assert.throws(() => log.setNote('x', 'a'.repeat(MAX_NOTE + 1)), RangeError);
});

test('P1-5: saved investigations survive a round trip; corrupt entries are skipped', () => {
  const log = new InvestigationLog();
  log.setStatus('a', 'resolved', 5);
  const { log: back, skipped } = InvestigationLog.fromJSON(JSON.parse(JSON.stringify([...log.toJSON(),
    ['b', { status: 'hacked', note: '', updated: null }], 'nonsense', ['', { status: 'open', note: 'x', updated: null }]])));
  assert.equal(back.get('a').status, 'resolved');
  assert.equal(skipped, 3);
  assert.equal(InvestigationLog.fromJSON({ not: 'an array' }).log.size, 0);
});

// ---------- P1-4: paging ----------
test('P1-4: paginate clamps the page and reports the range', () => {
  const rows = Array.from({ length: 250 }, (_, i) => i);
  assert.deepEqual(({ ...paginate(rows, 2, 100), rows: undefined }), { rows: undefined, page: 2, pages: 3, from: 200, to: 250, total: 250 });
  assert.equal(paginate(rows, 99, 100).page, 2);
  assert.equal(paginate(rows, -5, 100).page, 0);
  assert.equal(paginate([], 3, 100).pages, 1);
});

test('intel count covers the current dataset only, not the whole lookup cache', async () => {
  // The cache still holds results from an earlier, bigger log.
  const reputation = new Map([
    ['203.0.113.5', { status: 'ok', value: {} }], ['203.0.113.6', { status: 'ok', value: {} }],
    ['203.0.113.7', { status: 'error', reason: 'timeout' }], ['198.51.100.1', { status: 'ok', value: {} }],
    ['198.51.100.2', { status: 'ok', value: {} }],
  ]);
  const store = new LogStore();
  await parseTextAsync([
    '2026-11-18T09:00:00Z auth.ok user=a@example.test src=192.0.2.10',
    '2026-11-18T09:01:00Z auth.ok user=b@example.test src=192.0.2.11',
    '2026-11-18T09:02:00Z auth.ok user=a@example.test src=192.0.2.10',
  ].join('\n'), store);
  assert.deepEqual(intelCoverage(store.byIp.keys(), reputation), { checked: 0, failed: 0, unchecked: 2 });
  // Unique addresses: a repeated address counts once; errors are not "checked".
  assert.deepEqual(intelCoverage(['203.0.113.5', '203.0.113.5', '203.0.113.7', '192.0.2.10'], reputation),
    { checked: 1, failed: 1, unchecked: 1 });
});

test('settings summary marks only the thresholds that differ from the defaults', () => {
  const plain = summariseConfig(DEFAULT_CONFIG);
  assert.equal(plain.map((s) => `${s.code} ${s.text}`).join(' · '), 'WINDOW 5m · BF 10 · ST 8 · SP 15 · MFA 3 · CP 5');
  assert.ok(plain.every((s) => !s.changed));
  const changed = summariseConfig({ ...DEFAULT_CONFIG, bruteForceFails: 6 });
  assert.deepEqual(changed.filter((s) => s.changed).map((s) => s.code), ['BF']);
});
