/**
 * main.js — the interface: state, event handling and rendering.
 * Logic lives in the other modules; this file only connects them to the page.
 */
import { parseLine, isIPv4, REJECT_REASONS } from './parser.js';
import { LogStore } from './store.js';
import { detectAll, sanitizeConfig, summariseConfig, DEFAULT_CONFIG, KIND_LABELS } from './detect.js';
import { scoreIps, intelCoverage, SCORE_MAX } from './risk.js';
import { fetchText, validateFile, parseTextAsync, lookupReputationBatch, isAbort, TimeoutError, HttpError, InputError } from './async.js';
import { parseQuery, filterRecords, paginate } from './query.js';
import { InvestigationLog, STATUSES, MAX_NOTE } from './investigations.js';
import { el, fmtTime, fmtRange, fmtNum, debounce } from './dom.js';
import { createLiveFeed } from './synth.js';

document.getElementById('boot-warning')?.remove();   // modules loaded, so the app is running

const $ = (id) => document.getElementById(id);
const STORAGE_KEY = 'nexus-lab3-settings';
const INVESTIGATIONS_KEY = 'nexus-lab3-investigations';
const PAGE_SIZE = 100;

/* ---------------- State (one object, so it's easy to explain) ---------------- */
const state = {
  store: new LogStore(),
  cfg: { ...DEFAULT_CONFIG },
  blocklist: new Set(),
  allowlist: new Set(),
  findings: [],
  suppressed: [],
  queue: [],
  reputation: new Map(),          // ip -> {status, value|reason}
  query: parseQuery(''),
  typeFilter: 'all',
  flaggedOnly: false,
  range: null,                    // {start, end, label} from a chart bar
  evidence: null,                 // {records: Set, label} — the exact events behind one finding
  sort: { key: 'ts', dir: 1 },
  loadCtrl: null,                 // AbortController for the current load
  intelCtrl: null,                // AbortController for threat-intel lookups
  liveTimer: null,
  liveAdded: 0,
  source: '',
  timings: { parse: 0, analyse: 0 },
  investigations: new InvestigationLog(),  // finding id -> {status, note}: the analyst's records
  noteDrafts: new Map(),          // finding id -> unsaved note text (survives live re-renders)
  findingsStale: false,           // a re-render was skipped while the analyst was typing
  findingsByRecord: new Map(),    // event -> findings that use it (for the expanded event row)
  page: 0,                        // Events table page (PAGE_SIZE rows each)
  pageRows: [],                   // the events on the current page
  expanded: new Set(),            // events whose detail row is open
  processing: null,               // facts about the current/last load, for the processing panel
  lastSource: null,               // what to load again when Retry is pressed
};

/* ---------------- Settings persistence (never stores log data) ---------------- */
function loadSettings() {
  let raw;
  try {
    raw = localStorage.getItem(STORAGE_KEY);
  } catch {
    return;                       // storage blocked (private mode): run with defaults
  }
  if (!raw) return;
  try {
    const saved = JSON.parse(raw);
    const { cfg, warnings } = sanitizeConfig(saved.cfg);
    state.cfg = cfg;
    for (const ip of saved.blocklist ?? []) if (isIPv4(ip)) state.blocklist.add(ip);
    for (const ip of saved.allowlist ?? []) if (isIPv4(ip)) state.allowlist.add(ip);
    if (warnings.length) toast(`Saved settings were adjusted: ${warnings[0]}`, 'warn');
  } catch {
    toast('Saved settings could not be read, so defaults are used.', 'warn');
  }
}

function saveSettings() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ cfg: state.cfg, blocklist: [...state.blocklist], allowlist: [...state.allowlist] }));
  } catch {
    /* storage full or blocked: settings simply won't be remembered */
  }
}

function loadInvestigations() {
  let raw;
  try {
    raw = localStorage.getItem(INVESTIGATIONS_KEY);
  } catch {
    return;
  }
  if (!raw) return;
  try {
    const { log, skipped } = InvestigationLog.fromJSON(JSON.parse(raw));
    state.investigations = log;
    if (skipped) toast(`${skipped} saved investigation record${skipped > 1 ? 's were' : ' was'} invalid and ignored.`, 'warn');
  } catch {
    toast('Saved investigation notes could not be read, so they start empty.', 'warn');
  }
}

function saveInvestigations() {
  try {
    localStorage.setItem(INVESTIGATIONS_KEY, JSON.stringify(state.investigations));
  } catch {
    toast('Could not save investigation notes in this browser (storage blocked or full).', 'warn');
  }
}

/* ---------------- Loading (async, cancellable, never freezes the page) ---------------- */
async function load(source) {
  stopLive();
  state.loadCtrl?.abort(new DOMException('Replaced by a newer load', 'AbortError'));
  // Threat-intel lookups for the current data keep running: if this load fails or is cancelled,
  // that data stays on screen and still needs them. They are cancelled only when new data replaces it.
  const ctrl = new AbortController();
  state.loadCtrl = ctrl;
  state.lastSource = source;
  // Only the newest load may touch the page. An older one that finishes or fails late stays silent.
  const isCurrent = () => state.loadCtrl === ctrl;
  const proc = { label: source.label, status: 'loading', bytes: null, retries: 0 };
  state.processing = proc;
  setBusy(true);
  setProgress(0, `Loading ${source.label}…`);
  renderProcessing();
  const started = performance.now();

  try {
    let text;
    if (source.kind === 'url') {
      text = await fetchText(source.url, {
        signal: ctrl.signal,
        onRetry: (n, err) => {
          proc.retries = n;
          setProgress(0, `Retry ${n} of 2 after: ${err.message}`);
        },
      });
    } else if (source.kind === 'file') {
      const problem = validateFile(source.file);
      if (problem) throw new InputError(problem);
      proc.bytes = source.file.size;
      text = await source.file.text();
    } else {
      text = source.text;
    }
    ctrl.signal.throwIfAborted();                      // reading a file can't be cancelled mid-way
    proc.bytes ??= new TextEncoder().encode(text).length;

    if (!text.trim()) throw new InputError('The log is empty. Load a sample, drop a .log file, or paste some lines.');
    if (text.includes('\u0000')) throw new InputError('This looks like a binary file, not a text log.');

    // Parse into a NEW store. The old data is replaced only if this succeeds,
    // so a cancelled or failed load never leaves the page half-updated.
    const fresh = new LogStore();
    await parseTextAsync(text, fresh, {
      signal: ctrl.signal,
      onProgress: (fraction, lines) => setProgress(fraction, `Parsed ${fmtNum(lines)} lines…`),
    });
    ctrl.signal.throwIfAborted();                      // Cancel or a newer load arrived during the last chunk
    Object.assign(proc, {
      lines: fresh.linesRead,
      accepted: fresh.records.length,
      rejected: fresh.malformedCount,
      ignored: fresh.ignoredLines,
      reasons: new Map(fresh.rejectCounts),
      ms: performance.now() - started,
    });
    if (fresh.records.length === 0) {
      throw new InputError(`No readable sign-in events (${fresh.malformedCount} unreadable lines). `
        + 'Expected lines like: 2026-11-18T16:38:02Z auth.fail user=j.doe@example.test src=198.51.100.17');
    }

    state.intelCtrl?.abort();                          // lookups for the old data are no longer needed
    state.store = fresh;
    state.source = source.label;
    state.timings.parse = performance.now() - started;
    state.range = null;
    state.evidence = null;
    state.page = 0;
    state.expanded.clear();
    proc.status = 'done';
    analyse();
    const skipped = fresh.malformedCount;
    setStatus(`Loaded ${source.label}: ${fmtNum(fresh.records.length)} events`
      + (skipped ? `, ${skipped} unreadable line${skipped > 1 ? 's' : ''} skipped (see below).` : '.'), skipped ? 'warn' : 'ok');
    enrichReputation();
  } catch (err) {
    if (!isCurrent()) return;                          // a newer load owns the status line now
    proc.status = isAbort(err) ? 'cancelled' : 'failed';
    if (isAbort(err)) {
      setStatus(`Load cancelled. ${state.store.records.length ? 'The previous data is still shown.' : ''}`, 'warn');
    } else {
      setStatus(describeError(err), 'error');
    }
  } finally {
    if (isCurrent()) {
      state.loadCtrl = null;
      setBusy(false);
      renderProcessing();
    }
  }
}

function describeError(err) {
  if (err instanceof InputError) return err.message;
  if (err instanceof TimeoutError) return `${err.message}. The server is slow or unreachable; try again.`;
  if (err instanceof HttpError) {
    return err.status === 404 ? `File not found (HTTP 404). ${err.message}.` : `The server returned an error. ${err.message}.`;
  }
  if (err instanceof TypeError && /fetch/i.test(err.message)) {
    return 'Network error: the file could not be downloaded. Check your connection, or open the app through Live Server.';
  }
  console.error(err);
  return `Unexpected error: ${err.message}`;
}

/* ---------------- Analysis ---------------- */
function analyse() {
  const t0 = performance.now();
  state.store.ensureSorted();
  const { findings, suppressed } = detectAll(state.store, state.cfg);
  state.findings = findings;
  state.suppressed = suppressed;
  state.findingsByRecord = new Map();
  for (const f of [...findings, ...suppressed]) {
    for (const r of f.records) {
      if (!state.findingsByRecord.has(r)) state.findingsByRecord.set(r, []);
      state.findingsByRecord.get(r).push(f);
    }
  }
  rescore();
  state.timings.analyse = performance.now() - t0;
  renderAll();
}

function rescore() {
  state.queue = scoreIps(state.store, state.findings,
    { reputation: state.reputation, allowlist: state.allowlist, blocklist: state.blocklist, dismissed: state.investigations.dismissed() });
}

/** Ask the (simulated) threat-intel API about the riskiest addresses. Runs in the background. */
async function enrichReputation({ retry = false } = {}) {
  const ips = state.queue.slice(0, 12).map((r) => r.ip)
    .filter((ip) => !state.reputation.has(ip) || (retry && state.reputation.get(ip).status === 'error'));
  if (!ips.length) {
    // Nothing new to ask. Unless a lookup is still running (it reports when done), say what the
    // CURRENT data has, so the line never keeps describing a previous log.
    if (!state.intelCtrl) reportIntel();
    return;
  }

  state.intelCtrl?.abort();
  const ctrl = new AbortController();
  state.intelCtrl = ctrl;
  setIntel(`Threat intel: checking ${ips.length} address${ips.length > 1 ? 'es' : ''}…`, 'busy');
  try {
    const results = await lookupReputationBatch(ips, {
      simulateOutage: $('sim-outage').checked,
      signal: ctrl.signal,
      onProgress: (done, total) => setIntel(`Threat intel: ${done} of ${total} checked…`, 'busy'),
    });
    for (const [ip, result] of results) state.reputation.set(ip, result);
    rescore();
    renderQueue();
    renderTable();
    const failed = [...results.values()].filter((r) => r.status === 'error');
    if (failed.length === results.size) {
      setIntel(`Threat intel unavailable: ${failed[0].reason}. ${failed.length} new address${failed.length > 1 ? 'es are' : ' is'} `
        + 'scored on log evidence only; addresses checked earlier keep their cached result.', 'error', true);
    } else if (failed.length) {
      setIntel(`Threat intel: ${results.size - failed.length} checked, ${failed.length} failed (scored on log evidence only).`, 'warn', true);
    } else {
      reportIntel();
    }
  } catch (err) {
    if (!isAbort(err)) setIntel(`Threat intel error: ${err.message}`, 'error', true);
  } finally {
    if (state.intelCtrl === ctrl) state.intelCtrl = null;
  }
}

/** Threat-intel status for the data on screen: unique addresses in THIS dataset that have a result
 *  (the cache also holds addresses from earlier logs, so its size is not the answer). */
function reportIntel() {
  if (!state.queue.length) {
    setIntel('Threat intel: no risky addresses to check.', 'ok');
    return;
  }
  const { checked, failed } = intelCoverage(state.store.byIp.keys(), state.reputation);
  if (failed) {
    setIntel(`Threat intel: ${fmtNum(checked)} checked, ${fmtNum(failed)} unavailable (scored on log evidence only).`, 'warn', true);
  } else {
    setIntel(`Threat intel: ${fmtNum(checked)} address${checked === 1 ? '' : 'es'} checked.`, 'ok');
  }
}

/* ---------------- Live mode (the data keeps changing) ---------------- */
const liveAnalyse = debounce(() => {
  analyse();
  enrichReputation();
}, 600);

function startLive() {
  if (!state.store.records.length) {
    toast('Load a log first, then start live mode.', 'warn');
    $('live-toggle').checked = false;
    return;
  }
  const feed = createLiveFeed(Date.now() & 0xffff, [...state.store.byUser.keys()], state.store.records.at(-1).ts);
  state.liveAdded = 0;
  state.liveTimer = setInterval(() => {
    for (const line of feed()) {
      try {
        const rec = parseLine(line, 0);                // line 0 = live event, not from the file
        if (rec) {
          state.store.add(rec);
          state.liveAdded++;
        }
      } catch (err) {
        state.store.addMalformed({ line: 0, text: line, error: err.message, code: err.code });
      }
    }
    $('live-badge').textContent = `LIVE · +${fmtNum(state.liveAdded)} events`;
    liveAnalyse();
  }, 700);
  $('live-badge').hidden = false;
  toast('Live mode on: new events stream in and the analysis updates itself.', 'ok');
}

function stopLive() {
  if (state.liveTimer) clearInterval(state.liveTimer);
  state.liveTimer = null;
  $('live-toggle').checked = false;
  $('live-badge').hidden = true;
}

/* ---------------- Rendering ---------------- */
function renderAll() {
  renderProcessing();
  renderKpis();
  renderErrors();
  renderQueue();
  renderFindings();
  renderChart();
  renderTable();
}

function renderKpis() {
  const s = state.store;
  const fails = s.count('auth.fail');
  const oks = s.count('auth.ok');
  const dismissed = state.investigations.dismissed();
  const active = state.findings.filter((f) => !dismissed.has(f.id));
  const fp = state.findings.length - active.length;
  const serious = active.some((f) => f.severity === 'critical' || f.severity === 'high');
  const attempts = fails + oks;
  const loaded = s.records.length > 0;
  // Cyber-only context lines for the three primary tiles (hidden by CSS in Dark and Light).
  const bySeverity = ['critical', 'high', 'medium']
    .map((sev) => [sev, active.filter((f) => f.severity === sev).length]).filter(([, n]) => n);
  const findingsCtx = !loaded ? 'awaiting a log' : bySeverity.length ? bySeverity.map(([sev, n]) => `${n} ${sev}`).join(' · ') : 'no attacks detected';
  const items = [
    // [label, value, tone, sub, group, cyber sub]
    ['Events', fmtNum(s.records.length), null, null, 'secondary'],
    ['Failed sign-ins', fmtNum(fails), null, null, 'primary', loaded ? `of ${fmtNum(attempts)} attempts` : null],
    ['Success rate', attempts ? `${Math.round((oks / attempts) * 100)}%` : '—', null, null, 'primary',
      attempts ? `${fmtNum(oks)} of ${fmtNum(attempts)}` : null],
    ['Addresses', fmtNum(s.byIp.size), null, null, 'secondary'],
    ['Accounts', fmtNum(s.byUser.size), null, null, 'secondary'],
    ['Findings', fmtNum(active.length), serious ? 'crit' : null, fp ? `${fp} false positive${fp > 1 ? 's' : ''} excluded` : null, 'lead', findingsCtx],
    ['Load + analysis', loaded ? `${Math.round(state.timings.parse + state.timings.analyse)} ms` : '—', null, null, 'secondary'],
  ];
  $('kpis').replaceChildren(...items.map(([label, value, tone, sub, group, cySub]) => el('li', { class: 'kpi', dataset: tone ? { tone, group } : { group } },
    el('span', { class: 'kpi-label' }, label), el('span', { class: 'kpi-value' }, value),
    cySub ? el('span', { class: 'kpi-ctx cy-only' }, cySub) : null,
    sub ? el('span', { class: 'kpi-sub' }, sub) : null)));
  renderNavCounts();
}

/** Empty list item. Dark and Light keep their original sentence; Cyber shows guidance with a next step. */
function emptyItem(plain, cyberText, link) {
  return el('li', { class: 'empty' }, el('span', { class: 'cy-hide' }, plain),
    el('span', { class: 'cy-only empty-guide' }, el('span', {}, cyberText), link));
}
const LOAD_LINK = () => el('a', { href: '#load-title', class: 'guide-link' }, '→ /01 Load a log');
const SETTINGS_LINK = () => el('a', { href: '#settings-title', class: 'guide-link', dataset: { action: 'open-settings' } }, '→ Adjust thresholds in /06 Settings');
// The five attack detectors, in the order an attack usually escalates ("Brute force" -> "brute force", "MFA" stays).
const DETECTORS = ['brute-force', 'credential-stuffing', 'password-spray', 'mfa-fatigue', 'likely-compromise']
  .map((kind) => KIND_LABELS[kind].replace(/^[A-Z][a-z]/, (m) => m.toLowerCase()));

/** Cyber section nav: live counts next to each link (hidden by CSS in Dark and Light). */
function renderNavCounts() {
  const loaded = state.store.records.length > 0;
  const dismissed = state.investigations.dismissed();
  const counts = {
    queue: state.queue.length,
    findings: state.findings.filter((f) => !dismissed.has(f.id)).length,
    events: state.store.records.length,
  };
  for (const [key, n] of Object.entries(counts)) {
    const out = document.querySelector(`#sec-nav [data-count="${key}"]`);
    if (out) out.textContent = loaded ? fmtNum(n) : '';
  }
}

const fmtBytes = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
const PROC_STATUS = { loading: ['Loading…', 'busy'], done: ['Complete', 'ok'], failed: ['Failed', 'error'], cancelled: ['Cancelled', 'warn'] };

/** Processing panel: what was loaded, and what happened to every line of it. */
function renderProcessing() {
  const p = state.processing;
  $('processing').hidden = !p;
  if (!p) return;
  const [statusText, kind] = PROC_STATUS[p.status];
  const rows = [['Source', p.label], ['Status', statusText]];
  if (p.bytes != null) rows.push(['Size', fmtBytes(p.bytes)]);
  if (p.lines != null) {
    rows.push(['Lines read', `${fmtNum(p.lines)} = ${fmtNum(p.accepted)} accepted + ${fmtNum(p.rejected)} rejected + ${fmtNum(p.ignored)} blank or comment`]);
    rows.push(['Load time', `${Math.round(p.ms)} ms (download + parse) · ${p.ms > 0 ? fmtNum(Math.round(p.lines / (p.ms / 1000))) : '—'} lines/s`]);
  }
  if (p.retries) rows.push(['Network retries', String(p.retries)]);
  $('processing-list').replaceChildren(...rows.flatMap(([term, value]) => [el('dt', {}, term), el('dd', {}, value)]));
  const reasons = p.reasons ? [...p.reasons] : [];
  $('reject-breakdown').hidden = !reasons.length;
  $('reject-breakdown').replaceChildren(...reasons.map(([code, n]) => el('li', {}, `${REJECT_REASONS.get(code) ?? code}: ${fmtNum(n)}`)));
  $('processing').dataset.kind = kind;
  $('btn-retry-load').hidden = !((p.status === 'failed' || p.status === 'cancelled') && state.lastSource);
}

function renderErrors() {
  const s = state.store;
  $('errors-panel').hidden = s.malformedCount === 0;
  if (!s.malformedCount) return;
  $('errors-summary').textContent = `${s.malformedCount} line${s.malformedCount > 1 ? 's' : ''} could not be read and were skipped`;
  $('errors-list').replaceChildren(...s.malformed.slice(0, 50).map((m) =>
    el('li', {}, el('strong', {}, m.line ? `Line ${m.line}: ` : 'Live event: '), m.error, el('code', { class: 'raw' }, m.text.slice(0, 160)))));
}

function renderQueue() {
  const list = $('queue-list');
  if (!state.queue.length) {
    const n = state.store.byIp.size;
    list.replaceChildren(state.store.records.length
      ? emptyItem('No risky addresses with the current settings.',
        `${fmtNum(n)} address${n === 1 ? '' : 'es'} scored: none has risk evidence at the current thresholds.`, SETTINGS_LINK())
      : emptyItem('Load a log to see risky addresses here.',
        'No log loaded. Addresses are ranked here by risk, with every point explained, once a log is analysed.', LOAD_LINK()));
    renderNavCounts();
    return;
  }
  list.replaceChildren(...state.queue.slice(0, 15).map((row) => {
    const level = row.score >= 70 ? 'high' : row.score >= 40 ? 'medium' : 'low';
    const blocked = state.blocklist.has(row.ip);
    const allowed = state.allowlist.has(row.ip);
    return el('li', { class: `q-item lvl-${level}` },
      el('div', { class: 'q-head' },
        el('span', { class: 'score', title: `Risk score out of ${SCORE_MAX}` }, row.score),
        el('button', { class: 'ip-link', type: 'button', dataset: { action: 'focus', ip: row.ip } }, row.ip),
        el('span', { class: `action-tag act-${row.action.toLowerCase()}` }, row.action),
        row.intel === 'pending' ? el('span', { class: 'muted small' }, 'intel…') : null),
      el('ul', { class: 'reasons' }, row.reasons.map((r) =>
        el('li', { class: r.counted ? null : 'not-counted' },
          r.points ? el('span', { class: 'pts' }, r.points > 0 ? `+${r.points}` : r.points) : el('span', { class: 'pts muted' }, '·'), r.text))),
      el('p', { class: 'ledger-total small' }, row.capped ? `Total ${row.raw}, capped at ${SCORE_MAX}`
        : row.floored ? `Total ${row.raw}, floored at 0` : `Total ${row.raw}`),
      el('div', { class: 'q-actions' },
        blocked
          ? el('button', { class: 'btn small-btn', type: 'button', dataset: { action: 'unblock', ip: row.ip } }, 'Unblock')
          : el('button', { class: 'btn danger small-btn', type: 'button', dataset: { action: 'block', ip: row.ip } }, 'Block'),
        allowed
          ? el('button', { class: 'btn ghost small-btn', type: 'button', dataset: { action: 'unallow', ip: row.ip } }, 'Remove from allowlist')
          : el('button', { class: 'btn ghost small-btn', type: 'button', dataset: { action: 'allow', ip: row.ip } }, 'Allowlist')));
  }));
  renderNavCounts();
}

/** One finding. `triage` adds the analyst's status and note (not for benign look-alikes). */
function findingItem(f, triage = true) {
  const inv = state.investigations.get(f.id);
  const draft = state.noteDrafts.get(f.id);
  const label = `${KIND_LABELS[f.kind]} ${f.ip ?? f.user}`;
  return el('li', { class: `finding sev-${f.severity}${inv.status === 'false-positive' ? ' is-fp' : ''}` },
    el('div', { class: 'f-head' },
      el('span', { class: 'sev' }, f.severity),
      el('strong', {}, KIND_LABELS[f.kind]),
      el('span', { class: 'muted small' }, fmtRange(f.start, f.end)),
      inv.status !== 'open' ? el('span', { class: `status-tag st-${inv.status}` }, STATUSES.get(inv.status)) : null),
    el('p', { class: 'f-subject mono small' }, [f.ip, f.user].filter(Boolean).join(' → ')),
    el('p', { class: 'small' }, f.explanation),
    el('div', { class: 'f-actions' },
      el('button', { class: 'btn ghost small-btn', type: 'button', dataset: { action: 'show-finding', id: f.id } }, `Show these ${f.count} events`),
      triage ? el('label', { class: 'f-status small' }, 'Status',
        el('select', { dataset: { change: 'status', id: f.id }, 'aria-label': `Status of ${label}` },
          [...STATUSES].map(([value, text]) => el('option', { value, selected: value === inv.status }, text)))) : null),
    triage ? el('details', { class: 'f-note', open: Boolean(draft ?? inv.note) },
      el('summary', { class: 'small' }, inv.note ? 'Analyst note' : 'Add a note'),
      el('textarea', { rows: 2, maxlength: MAX_NOTE, dataset: { noteFor: f.id }, 'aria-label': `Analyst note for ${label}` }, draft ?? inv.note),
      el('div', { class: 'inline small' },
        el('button', { class: 'btn small-btn', type: 'button', dataset: { action: 'save-note', id: f.id } }, 'Save note'),
        inv.updated ? el('span', { class: 'muted' }, `Last change ${fmtTime(inv.updated)} UTC`) : null)) : null);
}

function renderFindings({ force = false } = {}) {
  const list = $('findings-list');
  // Don't rebuild the list under the analyst's cursor (live mode re-renders every few seconds).
  if (!force && list.contains(document.activeElement) && document.activeElement.matches('textarea, select')) {
    state.findingsStale = true;
    return;
  }
  state.findingsStale = false;
  const n = state.store.records.length;
  list.replaceChildren(...(state.findings.length
    ? state.findings.map((f) => findingItem(f))
    : [n
      ? emptyItem('No attacks found with the current settings.',
        `${fmtNum(n)} event${n === 1 ? '' : 's'} checked by ${DETECTORS.length} detectors: no attacks at the current thresholds.`, SETTINGS_LINK())
      : emptyItem('Findings appear here after loading.',
        `No log loaded. Detectors ready: ${DETECTORS.join(' · ')}.`, LOAD_LINK())]));
  renderNavCounts();
  $('suppressed-panel').hidden = !state.suppressed.length;
  $('suppressed-summary').textContent = `${state.suppressed.length} look-alike${state.suppressed.length > 1 ? 's' : ''} judged benign`;
  $('suppressed-list').replaceChildren(...state.suppressed.map((f) => findingItem(f, false)));
}

function renderChart() {
  const svg = $('chart');
  const NS = 'http://www.w3.org/2000/svg';
  const recs = state.store.records;
  svg.replaceChildren();
  if (!recs.length) {
    $('chart-axis').replaceChildren(el('span', { class: 'cy-hide' }, 'No data yet.'),
      el('span', { class: 'cy-only' }, 'No data yet. Sign-ins are plotted here after a log is loaded.'));
    return;
  }
  const start = recs[0].ts;
  const span = Math.max(1, recs.at(-1).ts - start);
  const bucketMs = span <= 2 * 3_600_000 ? 60_000 : span <= 14 * 3_600_000 ? 10 * 60_000 : 30 * 60_000;
  const n = Math.floor(span / bucketMs) + 1;
  const fails = new Array(n).fill(0);
  const oks = new Array(n).fill(0);
  for (const r of recs) {
    const i = Math.floor((r.ts - start) / bucketMs);
    if (r.type === 'auth.fail') fails[i]++;
    else if (r.type === 'auth.ok') oks[i]++;
  }
  const alert = new Set();
  for (const f of state.findings) {
    for (let i = Math.floor((f.start - start) / bucketMs); i <= Math.floor((f.end - start) / bucketMs); i++) alert.add(i);
  }
  const max = Math.max(1, ...fails, ...oks);
  const w = 1000 / n;
  for (let i = 0; i < n; i++) {
    const g = document.createElementNS(NS, 'g');
    g.dataset.bucket = i;
    g.classList.add('bucket');
    const title = document.createElementNS(NS, 'title');
    const t0 = start + i * bucketMs;
    title.textContent = `${fmtRange(t0, t0 + bucketMs)}: ${fails[i]} failed, ${oks[i]} ok`;
    const hit = document.createElementNS(NS, 'rect');
    Object.entries({ x: i * w, y: 0, width: w, height: 200, class: 'hit' }).forEach(([k, v]) => hit.setAttribute(k, v));
    g.append(title, hit);
    if (alert.has(i)) {
      const a = document.createElementNS(NS, 'rect');
      Object.entries({ x: i * w, y: 0, width: w, height: 6, class: 'bar-alert' }).forEach(([k, v]) => a.setAttribute(k, v));
      g.append(a);
    }
    const okH = (oks[i] / max) * 185;
    const failH = (fails[i] / max) * 185;
    const okBar = document.createElementNS(NS, 'rect');
    Object.entries({ x: i * w + w * 0.15, y: 200 - okH, width: w * 0.32, height: okH, class: 'bar-ok' }).forEach(([k, v]) => okBar.setAttribute(k, v));
    const failBar = document.createElementNS(NS, 'rect');
    Object.entries({ x: i * w + w * 0.53, y: 200 - failH, width: w * 0.32, height: failH, class: 'bar-fail' }).forEach(([k, v]) => failBar.setAttribute(k, v));
    g.append(okBar, failBar);
    svg.append(g);
  }
  svg.dataset.start = start;
  svg.dataset.bucketMs = bucketMs;
  $('chart-axis').textContent = `${fmtTime(start).slice(0, 5)} → ${fmtTime(recs.at(-1).ts).slice(0, 5)} UTC · each bar = ${bucketMs / 60_000} min · tallest = ${max} events`;
}

function filteredRecords() {
  const risky = state.flaggedOnly ? new Set(state.queue.filter((r) => r.score >= 40 || r.action === 'Blocked').map((r) => r.ip)) : null;
  const out = filterRecords(state.store.records, {
    evidence: state.evidence?.records ?? null,
    typeFilter: state.typeFilter,
    range: state.range,
    risky,
    query: state.query,
  });
  const { key, dir } = state.sort;
  if (key !== 'ts' || dir !== 1) {
    out.sort((a, b) => dir * String(a[key] ?? '').localeCompare(String(b[key] ?? ''), 'en', { numeric: true }) || a.ts - b.ts);
  }
  return out;
}

/** The Detail column: why it failed, how it succeeded, or which policy fired. */
function detailText(r) {
  if (r.reason) return r.reason;
  if (r.method) return `method: ${r.method}`;
  if (r.policy) return `policy: ${r.policy}`;
  return '';
}

function eventDetailRow(r) {
  const related = state.findingsByRecord.get(r) ?? [];
  const field = (term, ...value) => [el('dt', {}, term), el('dd', {}, ...value)];
  return el('tr', { class: 'detail-row' }, el('td', { colspan: 7 },
    el('dl', { class: 'event-detail' },
      field('Source line', r.line ? `#${r.line}` : 'live event'),
      field('Reason', r.reason ?? '—'),
      field('Method', r.method ?? '—'),
      field('Policy', r.policy ?? '—'),
      field('User-agent', el('code', {}, r.ua || '—')),                 // textContent: never run as HTML
      field('Raw line', el('code', { class: 'raw-line' }, r.raw ?? '')),
      field('Findings', related.length
        ? related.map((f) => el('button', { class: 'btn ghost small-btn', type: 'button', dataset: { action: 'show-finding', id: f.id } },
          `${KIND_LABELS[f.kind]} (${f.severity})`))
        : 'Not part of any finding'))));
}

function renderTable() {
  const page = paginate(filteredRecords(), state.page, PAGE_SIZE);
  state.page = page.page;
  state.pageRows = page.rows;
  const body = $('events-body');
  const frag = document.createDocumentFragment();
  page.rows.forEach((r, i) => {
    const open = state.expanded.has(r);
    frag.append(el('tr', { class: `t-${r.type.replace('.', '-')}${open ? ' is-open' : ''}` },
      el('td', { class: 'expand' }, el('button', {
        class: 'row-toggle', type: 'button', 'aria-expanded': String(open), dataset: { action: 'toggle-row', row: i },
        'aria-label': `${open ? 'Hide' : 'Show'} details of ${r.type} at ${fmtTime(r.ts)}`,
      }, open ? '▾' : '▸')),
      el('td', { class: 'mono' }, fmtTime(r.ts)),
      el('td', {}, el('span', { class: 'type-badge' }, r.type)),
      el('td', { class: 'mono' }, r.user),
      el('td', { class: 'mono' }, r.ip
        ? el('button', { class: 'ip-link', type: 'button', dataset: { action: 'focus', ip: r.ip } }, r.ip, state.blocklist.has(r.ip) ? el('span', { class: 'blocked-tag' }, 'blocked') : null)
        : '—'),
      el('td', {}, detailText(r)),
      el('td', { class: 'ua', title: r.ua }, r.ua)));   // textContent: HTML in the UA is shown, never run
    if (open) frag.append(eventDetailRow(r));
  });
  body.replaceChildren(frag);
  if (!page.total) {
    body.append(el('tr', {}, el('td', { colspan: 7, class: 'empty' }, state.store.records.length ? 'No events match these filters.' : 'No data loaded.')));
  }
  renderNavCounts();
  $('table-foot').textContent = page.total
    ? `Rows ${fmtNum(page.from + 1)}–${fmtNum(page.to)} of ${fmtNum(page.total)} matching event${page.total === 1 ? '' : 's'}.`
    : '0 matching events.';
  $('pager').hidden = page.pages <= 1;
  $('page-info').textContent = `Page ${page.page + 1} of ${fmtNum(page.pages)}`;
  $('page-prev').disabled = page.page === 0;
  $('page-next').disabled = page.page >= page.pages - 1;
  document.querySelectorAll('[data-sort]').forEach((b) => {
    const active = b.dataset.sort === state.sort.key;
    b.closest('th').setAttribute('aria-sort', active ? (state.sort.dir === 1 ? 'ascending' : 'descending') : 'none');
  });
  const chip = $('range-chip');
  const scope = state.evidence ? `Evidence: ${state.evidence.label}` : state.range ? `Time filter: ${state.range.label}` : '';
  chip.hidden = !scope;
  if (scope) {
    chip.replaceChildren(`${scope} `,
      el('button', { class: 'btn ghost small-btn', type: 'button', dataset: { action: 'clear-scope' } }, 'Clear ✕'),
      state.evidence?.findingId
        ? el('a', { href: '#findings-title', class: 'back-link cy-only', dataset: { action: 'back-to-finding', id: state.evidence.findingId } }, '← Back to /03 Findings')
        : null);
  }
}

/* ---------------- Small UI helpers ---------------- */
function setBusy(busy) {
  $('progress-row').hidden = !busy;
  for (const id of ['btn-sample', 'btn-large', 'btn-missing', 'btn-paste']) $(id).disabled = busy;
}
function setProgress(fraction, text) {
  $('progress').value = fraction;
  $('progress-text').textContent = text;
}
function setStatus(text, kind = 'ok') {
  const s = $('load-status');
  s.textContent = text;
  s.dataset.kind = kind;
}
function setIntel(text, kind, canRetry = false) {
  const s = $('intel-status');
  if (s.textContent !== text) s.textContent = text;   // same text again: don't re-announce it
  s.dataset.kind = kind;
  $('btn-retry-intel').hidden = !canRetry;
}
function toast(text, kind = 'ok') {
  const t = el('p', { class: `toast toast-${kind}` }, text);
  $('toasts').append(t);
  setTimeout(() => t.remove(), 5000);
}
/** Jump to the Events table showing one address, or one finding's exact evidence.
 *  Every other filter is reset, so nothing left over can hide the rows the user asked for. */
function focusEvents({ query = '', evidence = null }) {
  $('search').value = query;
  state.query = parseQuery(query);
  $('search-errors').textContent = '';
  state.typeFilter = 'all';
  $('type-filter').value = 'all';
  state.flaggedOnly = false;
  $('flagged-only').checked = false;
  state.range = null;
  state.evidence = evidence;
  state.page = 0;
  renderTable();
  navPinned = 'events';
  setNavCurrent('events');
  $('events-title').scrollIntoView({ behavior: scrollBehaviour() });
}
const scrollBehaviour = () => (matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth');

/** Any filter or sort change starts again at page 1. */
function refilter() {
  state.page = 0;
  renderTable();
}
function setList(ip, list, otherList, verb) {
  list.add(ip);
  otherList.delete(ip);
  saveSettings();
  rescore();
  renderQueue();
  renderTable();
  toast(`${ip} ${verb}.`, 'ok');
}

/* ---------------- Event handling ---------------- */
function wireEvents() {
  $('btn-sample').addEventListener('click', () => load({ kind: 'url', url: 'data/sample-small.log', label: 'sample day' }));
  $('btn-large').addEventListener('click', () => load({ kind: 'url', url: 'data/sample-large.log', label: 'large day' }));
  $('btn-missing').addEventListener('click', () => load({ kind: 'url', url: 'data/does-not-exist.log', label: 'a missing file' }));
  $('btn-paste').addEventListener('click', () => load({ kind: 'text', text: $('paste-input').value, label: 'pasted lines' }));
  $('btn-cancel').addEventListener('click', () => state.loadCtrl?.abort(new DOMException('Cancelled by user', 'AbortError')));

  // File picker + drag and drop
  $('file-input').addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (file) load({ kind: 'file', file, label: `"${file.name}"` });
    e.target.value = '';           // allow choosing the same file again
  });
  const zone = $('drop-zone');
  zone.addEventListener('dragover', (e) => {
    e.preventDefault();             // required, or the browser opens the file instead
    zone.classList.add('dragging');
  });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragging'));
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('dragging');
    const files = [...e.dataTransfer.files];
    if (!files.length) return setStatus('Nothing was dropped. Drop a .log or .txt file.', 'error');
    if (files.length > 1) toast(`${files.length} files dropped; only "${files[0].name}" was loaded.`, 'warn');
    load({ kind: 'file', file: files[0], label: `"${files[0].name}"` });
  });

  // One listener for every action button in the queue, findings and table (event delegation).
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    const { action, ip, id } = btn.dataset;
    if (action === 'focus') focusEvents({ query: `ip:${ip}` });
    else if (action === 'block') setList(ip, state.blocklist, state.allowlist, 'blocked');
    else if (action === 'allow') setList(ip, state.allowlist, state.blocklist, 'allowlisted (never auto-blocked)');
    else if (action === 'unblock' || action === 'unallow') {
      (action === 'unblock' ? state.blocklist : state.allowlist).delete(ip);
      saveSettings();
      rescore();
      renderQueue();
      renderTable();
    } else if (action === 'show-finding') {
      const f = [...state.findings, ...state.suppressed].find((x) => x.id === id);
      if (f) {
        focusEvents({ evidence: { records: new Set(f.records), findingId: f.id, label: `${KIND_LABELS[f.kind]} · ${f.ip ?? f.user} · ${fmtRange(f.start, f.end)} · ${f.count} events` } });
      }
    } else if (action === 'clear-scope') {
      state.range = null;
      state.evidence = null;
      refilter();
    } else if (action === 'toggle-row') {
      const row = btn.dataset.row;
      const r = state.pageRows[Number(row)];
      if (!r) return;
      if (state.expanded.has(r)) state.expanded.delete(r);
      else state.expanded.add(r);
      renderTable();
      document.querySelector(`[data-action="toggle-row"][data-row="${row}"]`)?.focus();   // keep keyboard place
    } else if (action === 'page-prev' || action === 'page-next') {
      state.page += action === 'page-next' ? 1 : -1;
      renderTable();
      $('events-body').closest('.table-wrap').scrollTop = 0;
    } else if (action === 'save-note') {
      const box = document.querySelector(`[data-note-for="${CSS.escape(id)}"]`);
      try {
        state.investigations.setNote(id, box?.value ?? '');
      } catch (err) {
        toast(err.message, 'error');
        box?.focus();
        return;
      }
      state.noteDrafts.delete(id);
      saveInvestigations();
      renderFindings({ force: true });
      toast('Note saved.', 'ok');
    } else if (action === 'retry-load' && state.lastSource) {
      load(state.lastSource);
    } else if (action === 'back-to-finding') {
      // Back to the finding whose evidence is shown (its "Show these N events" button), not just the section.
      const target = [...document.querySelectorAll('[data-action="show-finding"]')]
        .find((b) => b.dataset.id === id && b.closest('#findings-list, #suppressed-list') && b.checkVisibility());
      if (!target) return;                              // the finding is gone: the plain link jumps to /03
      e.preventDefault();
      navPinned = 'findings';
      setNavCurrent('findings');
      target.scrollIntoView({ block: 'center', behavior: scrollBehaviour() });
      target.focus({ preventScroll: true });
    } else if (action === 'open-settings') {
      setSettingsOpen(true);                            // the link itself then jumps to /06
    } else if (action === 'toggle-settings') {
      setSettingsOpen($('settings-card').dataset.collapsed === 'true');
    }
  });

  // Investigation status (one delegated listener for every finding's <select>).
  document.addEventListener('change', (e) => {
    const select = e.target.closest('[data-change="status"]');
    if (!select) return;
    const { id } = select.dataset;
    try {
      state.investigations.setStatus(id, select.value);
    } catch (err) {
      toast(err.message, 'error');
      return;
    }
    saveInvestigations();
    rescore();                                          // a false positive leaves the risk score
    renderQueue();
    renderKpis();
    renderFindings({ force: true });
    document.querySelector(`[data-change="status"][data-id="${CSS.escape(id)}"]`)?.focus();
    toast(select.value === 'false-positive'
      ? 'Marked false positive: it no longer counts towards risk scores.'
      : `Status set to ${STATUSES.get(select.value)}.`, 'ok');
  });
  // Unsaved note text is kept, so a live-mode refresh can't wipe it.
  document.addEventListener('input', (e) => {
    const box = e.target.closest('[data-note-for]');
    if (box) state.noteDrafts.set(box.dataset.noteFor, box.value);
  });
  $('findings-list').addEventListener('focusout', (e) => {
    if (state.findingsStale && !$('findings-list').contains(e.relatedTarget)) renderFindings();
  });

  // Chart: click a bar to filter by its time slot.
  $('chart').addEventListener('click', (e) => {
    const g = e.target.closest('.bucket');
    if (!g) return;
    const svg = $('chart');
    const start = Number(svg.dataset.start) + Number(g.dataset.bucket) * Number(svg.dataset.bucketMs);
    const end = start + Number(svg.dataset.bucketMs) - 1;
    state.range = { start, end, label: fmtRange(start, end + 1) };
    state.evidence = null;
    refilter();
  });

  // Search: debounced so typing stays smooth on 23,000 events.
  const runSearch = debounce(() => {
    state.query = parseQuery($('search').value);
    $('search-errors').textContent = state.query.errors.join(' ');
    refilter();
  }, 200);
  $('search').addEventListener('input', runSearch);
  $('type-filter').addEventListener('change', (e) => {
    state.typeFilter = e.target.value;
    refilter();
  });
  $('flagged-only').addEventListener('change', (e) => {
    state.flaggedOnly = e.target.checked;
    refilter();
  });
  document.querySelector('.events thead').addEventListener('click', (e) => {
    const key = e.target.closest('[data-sort]')?.dataset.sort;
    if (!key) return;
    state.sort = { key, dir: state.sort.key === key ? -state.sort.dir : 1 };
    refilter();
  });

  // Manual block form with validation.
  $('block-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const input = $('block-ip');
    const ip = input.value.trim();
    const msg = $('block-msg');
    let problem = null;
    if (!ip) problem = 'Type an IPv4 address first.';
    else if (!isIPv4(ip)) problem = `"${ip.slice(0, 20)}" is not a valid IPv4 address (four numbers 0–255, e.g. 203.0.113.42).`;
    else if (state.blocklist.has(ip)) problem = `${ip} is already blocked.`;
    else if (state.allowlist.has(ip)) problem = `${ip} is allowlisted. Remove it from the allowlist first.`;
    input.setAttribute('aria-invalid', problem ? 'true' : 'false');
    msg.textContent = problem ?? `${ip} blocked.`;
    msg.dataset.kind = problem ? 'error' : 'ok';
    if (problem) return input.focus();
    input.value = '';
    setList(ip, state.blocklist, state.allowlist, 'blocked');
  });

  $('btn-copy-blocklist').addEventListener('click', async () => {
    const text = [...state.blocklist].join('\n');
    if (!text) return toast('The blocklist is empty.', 'warn');
    try {
      await navigator.clipboard.writeText(text);
      toast(`Copied ${state.blocklist.size} address${state.blocklist.size > 1 ? 'es' : ''} to the clipboard.`, 'ok');
    } catch {
      toast(`Clipboard blocked by the browser. Blocklist: ${text.replace(/\n/g, ', ')}`, 'warn');
    }
  });

  // Threat intel controls
  $('btn-retry-intel').addEventListener('click', () => enrichReputation({ retry: true }));
  $('sim-outage').addEventListener('change', () => toast($('sim-outage').checked
    ? 'Outage simulation on. Load a log or press Retry to see how the app copes.'
    : 'Outage simulation off. Press Retry intel to fetch missing scores.', 'ok'));

  // Settings: update the label while dragging, re-analyse when released.
  const form = $('settings-form');
  form.addEventListener('input', (e) => {
    const out = form.querySelector(`output[data-for="${e.target.name}"]`);
    if (out) out.textContent = e.target.value;
  });
  form.addEventListener('change', () => {
    const { cfg, warnings } = sanitizeConfig(Object.fromEntries(new FormData(form)));
    state.cfg = { ...state.cfg, ...cfg };
    if (warnings.length) toast(warnings.join('; '), 'warn');
    saveSettings();
    renderSettingsSummary();
    if (state.store.records.length) {
      analyse();
      enrichReputation();
    }
  });
  $('btn-reset-settings').addEventListener('click', () => {
    state.cfg = { ...DEFAULT_CONFIG };
    applySettingsToForm();
    saveSettings();
    if (state.store.records.length) analyse();
    toast('Detection settings reset.', 'ok');
  });
  $('live-toggle').addEventListener('change', (e) => (e.target.checked ? startLive() : stopLive()));

  // Keyboard shortcuts: "/" jumps to search, Esc cancels a load or clears the search.
  document.addEventListener('keydown', (e) => {
    const typing = e.target.closest('input, textarea, select');
    if (e.key === '/' && !typing) {
      e.preventDefault();
      $('search').focus();
    } else if (e.key === 'Escape') {
      if (state.loadCtrl) state.loadCtrl.abort(new DOMException('Cancelled by user', 'AbortError'));
      else if (e.target === $('search') && $('search').value) {
        $('search').value = '';
        runSearch();
      }
    }
  });

  // Last line of defence: anything unexpected is shown, not swallowed.
  window.addEventListener('unhandledrejection', (e) => toast(`Unexpected problem: ${e.reason?.message ?? e.reason}`, 'error'));
  window.addEventListener('error', (e) => toast(`Unexpected error: ${e.message}`, 'error'));
}

function applySettingsToForm() {
  const form = $('settings-form');
  for (const input of form.querySelectorAll('input[type="range"]')) {
    input.value = state.cfg[input.name];
    form.querySelector(`output[data-for="${input.name}"]`).textContent = state.cfg[input.name];
  }
  renderSettingsSummary();
}

/** Cyber: the collapsed settings panel shows one line, e.g. "WINDOW 5m · BF 6 (changed) · …". */
function renderSettingsSummary() {
  const parts = summariseConfig(state.cfg);
  $('settings-summary').replaceChildren(...parts.flatMap((p, i) => [
    i ? ' · ' : '',
    el('span', { class: p.changed ? 'cfg changed' : 'cfg' }, `${p.code} ${p.text}`, p.changed ? el('span', { class: 'cfg-mark' }, ' (changed)') : null),
  ]));
}

/** Cyber only: open or close the sliders. Dark and Light ignore data-collapsed and always show them. */
function setSettingsOpen(open) {
  $('settings-card').dataset.collapsed = String(!open);
  $('btn-settings-toggle').setAttribute('aria-expanded', String(open));
  $('btn-settings-toggle').textContent = open ? 'Collapse' : 'Adjust';
}

/* ---------------- Cyber section nav: which section is on screen ---------------- */
let navPinned = null;                              // set by a nav click until the user scrolls by hand
function setNavCurrent(key) {
  for (const a of document.querySelectorAll('#sec-nav a')) {
    if (a.dataset.sec === key) a.setAttribute('aria-current', 'location');
    else a.removeAttribute('aria-current');
  }
}
function trackSection() {
  if (document.documentElement.dataset.theme !== 'cyber' || navPinned) return;
  const line = document.querySelector('.site-header').getBoundingClientRect().bottom + 24;
  let current = null;
  for (const a of document.querySelectorAll('#sec-nav a')) {
    const section = document.getElementById(a.hash.slice(1))?.closest('section');
    const box = section?.getBoundingClientRect();
    if (box && box.top <= line && box.bottom > line) {
      current = a.dataset.sec;
      break;                                         // side by side (/02 and /03): the first one wins
    }
  }
  setNavCurrent(current);
}
function wireSectionNav() {
  // Anchor jumps must land below the sticky header, whose height changes with width (and theme).
  const header = document.querySelector('.site-header');
  new ResizeObserver(() => document.documentElement.style.setProperty('--header-h', `${header.offsetHeight}px`)).observe(header);
  let queued = false;
  addEventListener('scroll', () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => {
      queued = false;
      trackSection();
    });
  }, { passive: true });
  // A nav click marks its own section, even where two sections share the same top (/02 and /03).
  $('sec-nav').addEventListener('click', (e) => {
    const a = e.target.closest('a[data-sec]');
    if (!a) return;
    navPinned = a.dataset.sec;
    setNavCurrent(a.dataset.sec);
  });
  const unpin = () => {
    navPinned = null;
  };
  addEventListener('wheel', unpin, { passive: true });
  addEventListener('touchstart', unpin, { passive: true });
  addEventListener('keydown', (e) => {
    if (['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End', ' '].includes(e.key)) unpin();
  });
}

/* ---------------- Start ---------------- */
loadSettings();
loadInvestigations();
applySettingsToForm();
wireEvents();
wireSectionNav();
renderAll();
