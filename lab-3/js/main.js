/**
 * main.js — the interface: state, event handling and rendering.
 * Logic lives in the other modules; this file only connects them to the page.
 */
import { parseLine, isIPv4 } from './parser.js';
import { LogStore } from './store.js';
import { detectAll, sanitizeConfig, DEFAULT_CONFIG, KIND_LABELS } from './detect.js';
import { scoreIps } from './risk.js';
import { fetchText, validateFile, parseTextAsync, lookupReputationBatch, isAbort, TimeoutError, HttpError, InputError } from './async.js';
import { parseQuery, filterRecords } from './query.js';
import { el, fmtTime, fmtRange, fmtNum, debounce } from './dom.js';
import { createLiveFeed } from './synth.js';

document.getElementById('boot-warning')?.remove();   // modules loaded, so the app is running

const $ = (id) => document.getElementById(id);
const STORAGE_KEY = 'nexus-lab3-settings';
const ROW_LIMIT = 200;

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

/* ---------------- Loading (async, cancellable, never freezes the page) ---------------- */
async function load(source) {
  stopLive();
  state.loadCtrl?.abort(new DOMException('Replaced by a newer load', 'AbortError'));
  const ctrl = new AbortController();
  state.loadCtrl = ctrl;
  setBusy(true);
  setProgress(0, `Loading ${source.label}…`);
  const started = performance.now();

  try {
    let text;
    if (source.kind === 'url') {
      text = await fetchText(source.url, {
        signal: ctrl.signal,
        onRetry: (n, err) => setProgress(0, `Retry ${n} of 2 after: ${err.message}`),
      });
    } else if (source.kind === 'file') {
      const problem = validateFile(source.file);
      if (problem) throw new InputError(problem);
      text = await source.file.text();
    } else {
      text = source.text;
    }

    if (!text.trim()) throw new InputError('The log is empty. Load a sample, drop a .log file, or paste some lines.');
    if (text.includes('\u0000')) throw new InputError('This looks like a binary file, not a text log.');

    // Parse into a NEW store. The old data is replaced only if this succeeds,
    // so a cancelled or failed load never leaves the page half-updated.
    const fresh = new LogStore();
    await parseTextAsync(text, fresh, {
      signal: ctrl.signal,
      onProgress: (fraction, lines) => setProgress(fraction, `Parsed ${fmtNum(lines)} lines…`),
    });
    if (fresh.records.length === 0) {
      throw new InputError(`No readable sign-in events (${fresh.malformedCount} unreadable lines). `
        + 'Expected lines like: 2026-11-18T16:38:02Z auth.fail user=j.doe@example.test src=198.51.100.17');
    }

    state.store = fresh;
    state.source = source.label;
    state.timings.parse = performance.now() - started;
    state.range = null;
    state.evidence = null;
    analyse();
    const skipped = fresh.malformedCount;
    setStatus(`Loaded ${source.label}: ${fmtNum(fresh.records.length)} events`
      + (skipped ? `, ${skipped} unreadable line${skipped > 1 ? 's' : ''} skipped (see below).` : '.'), skipped ? 'warn' : 'ok');
    enrichReputation();
  } catch (err) {
    if (isAbort(err)) {
      setStatus(`Load cancelled. ${state.store.records.length ? 'The previous data is still shown.' : ''}`, 'warn');
    } else {
      setStatus(describeError(err), 'error');
    }
  } finally {
    if (state.loadCtrl === ctrl) {
      state.loadCtrl = null;
      setBusy(false);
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
  rescore();
  state.timings.analyse = performance.now() - t0;
  renderAll();
}

function rescore() {
  state.queue = scoreIps(state.store, state.findings,
    { reputation: state.reputation, allowlist: state.allowlist, blocklist: state.blocklist });
}

/** Ask the (simulated) threat-intel API about the riskiest addresses. Runs in the background. */
async function enrichReputation({ retry = false } = {}) {
  const ips = state.queue.slice(0, 12).map((r) => r.ip)
    .filter((ip) => !state.reputation.has(ip) || (retry && state.reputation.get(ip).status === 'error'));
  if (!ips.length) return;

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
      setIntel(`Threat intel: ${fmtNum(state.reputation.size)} address${state.reputation.size > 1 ? 'es' : ''} checked.`, 'ok');
    }
  } catch (err) {
    if (!isAbort(err)) setIntel(`Threat intel error: ${err.message}`, 'error', true);
  } finally {
    if (state.intelCtrl === ctrl) state.intelCtrl = null;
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
        const rec = parseLine(line, state.store.records.length + 1);
        if (rec) {
          state.store.add(rec);
          state.liveAdded++;
        }
      } catch (err) {
        state.store.addMalformed({ line: 0, text: line, error: err.message });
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
  const items = [
    ['Events', fmtNum(s.records.length)],
    ['Failed sign-ins', fmtNum(fails)],
    ['Success rate', fails + oks ? `${Math.round((oks / (fails + oks)) * 100)}%` : '—'],
    ['Addresses', fmtNum(s.byIp.size)],
    ['Accounts', fmtNum(s.byUser.size)],
    ['Findings', fmtNum(state.findings.length)],
    ['Load + analysis', s.records.length ? `${Math.round(state.timings.parse + state.timings.analyse)} ms` : '—'],
  ];
  $('kpis').replaceChildren(...items.map(([label, value]) => el('li', { class: 'kpi' }, el('span', { class: 'kpi-label' }, label), el('span', { class: 'kpi-value' }, value))));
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
    list.replaceChildren(el('li', { class: 'empty' }, state.store.records.length ? 'No risky addresses with the current settings.' : 'Load a log to see risky addresses here.'));
    return;
  }
  list.replaceChildren(...state.queue.slice(0, 15).map((row) => {
    const level = row.score >= 70 ? 'high' : row.score >= 40 ? 'medium' : 'low';
    const blocked = state.blocklist.has(row.ip);
    const allowed = state.allowlist.has(row.ip);
    return el('li', { class: `q-item lvl-${level}` },
      el('div', { class: 'q-head' },
        el('span', { class: 'score', title: 'Risk score out of 100' }, row.score),
        el('button', { class: 'ip-link', type: 'button', dataset: { action: 'focus', ip: row.ip } }, row.ip),
        el('span', { class: `action-tag act-${row.action.toLowerCase()}` }, row.action),
        row.intel === 'pending' ? el('span', { class: 'muted small' }, 'intel…') : null),
      el('ul', { class: 'reasons' }, row.reasons.map((r) =>
        el('li', {}, r.points ? el('span', { class: 'pts' }, r.points > 0 ? `+${r.points}` : r.points) : el('span', { class: 'pts muted' }, '·'), r.text))),
      el('div', { class: 'q-actions' },
        blocked
          ? el('button', { class: 'btn small-btn', type: 'button', dataset: { action: 'unblock', ip: row.ip } }, 'Unblock')
          : el('button', { class: 'btn small-btn', type: 'button', dataset: { action: 'block', ip: row.ip } }, 'Block'),
        allowed
          ? el('button', { class: 'btn ghost small-btn', type: 'button', dataset: { action: 'unallow', ip: row.ip } }, 'Remove from allowlist')
          : el('button', { class: 'btn ghost small-btn', type: 'button', dataset: { action: 'allow', ip: row.ip } }, 'Allowlist')));
  }));
}

function findingItem(f) {
  return el('li', { class: `finding sev-${f.severity}` },
    el('div', { class: 'f-head' },
      el('span', { class: 'sev' }, f.severity),
      el('strong', {}, KIND_LABELS[f.kind]),
      el('span', { class: 'muted small' }, fmtRange(f.start, f.end))),
    el('p', { class: 'f-subject mono small' }, [f.ip, f.user].filter(Boolean).join(' → ')),
    el('p', { class: 'small' }, f.explanation),
    el('button', { class: 'btn ghost small-btn', type: 'button', dataset: { action: 'show-finding', id: f.id } }, `Show these ${f.count} events`));
}

function renderFindings() {
  const list = $('findings-list');
  list.replaceChildren(...(state.findings.length
    ? state.findings.map(findingItem)
    : [el('li', { class: 'empty' }, state.store.records.length ? 'No attacks found with the current settings.' : 'Findings appear here after loading.')]));
  $('suppressed-panel').hidden = !state.suppressed.length;
  $('suppressed-summary').textContent = `${state.suppressed.length} look-alike${state.suppressed.length > 1 ? 's' : ''} judged benign`;
  $('suppressed-list').replaceChildren(...state.suppressed.map(findingItem));
}

function renderChart() {
  const svg = $('chart');
  const NS = 'http://www.w3.org/2000/svg';
  const recs = state.store.records;
  svg.replaceChildren();
  if (!recs.length) {
    $('chart-axis').textContent = 'No data yet.';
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

function renderTable() {
  const rows = filteredRecords();
  const body = $('events-body');
  const frag = document.createDocumentFragment();
  for (const r of rows.slice(0, ROW_LIMIT)) {
    frag.append(el('tr', { class: `t-${r.type.replace('.', '-')}` },
      el('td', { class: 'mono' }, fmtTime(r.ts)),
      el('td', {}, el('span', { class: 'type-badge' }, r.type)),
      el('td', { class: 'mono' }, r.user),
      el('td', { class: 'mono' }, r.ip
        ? el('button', { class: 'ip-link', type: 'button', dataset: { action: 'focus', ip: r.ip } }, r.ip, state.blocklist.has(r.ip) ? el('span', { class: 'blocked-tag' }, 'blocked') : null)
        : '—'),
      el('td', {}, r.reason ?? ''),
      el('td', { class: 'ua', title: r.ua }, r.ua)));   // textContent: HTML in the UA is shown, never run
  }
  body.replaceChildren(frag);
  if (!rows.length) {
    body.append(el('tr', {}, el('td', { colspan: 6, class: 'empty' }, state.store.records.length ? 'No events match these filters.' : 'No data loaded.')));
  }
  $('table-foot').textContent = rows.length > ROW_LIMIT
    ? `Showing the first ${ROW_LIMIT} of ${fmtNum(rows.length)} matching events. Narrow the search to see others.`
    : `${fmtNum(rows.length)} matching event${rows.length === 1 ? '' : 's'}.`;
  document.querySelectorAll('[data-sort]').forEach((b) => {
    const active = b.dataset.sort === state.sort.key;
    b.closest('th').setAttribute('aria-sort', active ? (state.sort.dir === 1 ? 'ascending' : 'descending') : 'none');
  });
  const chip = $('range-chip');
  const scope = state.evidence ? `Evidence: ${state.evidence.label}` : state.range ? `Time filter: ${state.range.label}` : '';
  chip.hidden = !scope;
  if (scope) {
    chip.replaceChildren(`${scope} `,
      el('button', { class: 'btn ghost small-btn', type: 'button', dataset: { action: 'clear-scope' } }, 'Clear ✕'));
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
  s.textContent = text;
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
  renderTable();
  $('events-title').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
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
        focusEvents({ evidence: { records: new Set(f.records), label: `${KIND_LABELS[f.kind]} · ${f.ip ?? f.user} · ${fmtRange(f.start, f.end)} · ${f.count} events` } });
      }
    } else if (action === 'clear-scope') {
      state.range = null;
      state.evidence = null;
      renderTable();
    }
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
    renderTable();
  });

  // Search: debounced so typing stays smooth on 23,000 events.
  const runSearch = debounce(() => {
    state.query = parseQuery($('search').value);
    $('search-errors').textContent = state.query.errors.join(' ');
    renderTable();
  }, 200);
  $('search').addEventListener('input', runSearch);
  $('type-filter').addEventListener('change', (e) => {
    state.typeFilter = e.target.value;
    renderTable();
  });
  $('flagged-only').addEventListener('change', (e) => {
    state.flaggedOnly = e.target.checked;
    renderTable();
  });
  document.querySelector('.events thead').addEventListener('click', (e) => {
    const key = e.target.closest('[data-sort]')?.dataset.sort;
    if (!key) return;
    state.sort = { key, dir: state.sort.key === key ? -state.sort.dir : 1 };
    renderTable();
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
}

/* ---------------- Start ---------------- */
loadSettings();
applySettingsToForm();
wireEvents();
renderAll();
