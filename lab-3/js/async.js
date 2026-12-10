/**
 * async.js — everything that must NOT freeze the page.
 *
 *   fetchText()            network load with a timeout, retries with back-off, and cancel
 *   parseTextAsync()       parses big logs in chunks, yielding to the browser between chunks
 *   lookupReputationBatch() a (simulated) threat-intel API: slow, can fail, results cached
 */
import { parseLine, ParseError } from './parser.js';

export class TimeoutError extends Error {
  constructor(message) {
    super(message);
    this.name = 'TimeoutError';
  }
}
export class HttpError extends Error {
  constructor(status, url) {
    super(`HTTP ${status} for ${url}`);
    this.name = 'HttpError';
    this.status = status;
  }
}
/** Bad input from the user (wrong file, empty text…): shown as-is, never as a crash. */
export class InputError extends Error {
  constructor(message) {
    super(message);
    this.name = 'InputError';
  }
}

export const isAbort = (err) => err?.name === 'AbortError';

/** setTimeout as a promise that can be cancelled. */
export function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => {
      clearTimeout(timer);
      reject(signal.reason);
    }, { once: true });
  });
}

/** Reject if `promise` takes longer than `ms`. */
export function withTimeout(promise, ms, message) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new TimeoutError(message)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/** Let the browser paint and handle clicks before we continue. */
const yieldToBrowser = () =>
  (globalThis.scheduler?.yield ? globalThis.scheduler.yield() : new Promise((resolve) => setTimeout(resolve, 0)));

/**
 * Fetch a text file. Retries network errors, timeouts and 5xx (not 404: retrying won't help).
 * @param {{timeoutMs?:number, retries?:number, signal?:AbortSignal, onRetry?:(n:number, err:Error)=>void}} options
 */
export async function fetchText(url, { timeoutMs = 8000, retries = 2, signal, onRetry } = {}) {
  for (let attempt = 0; ; attempt++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(new TimeoutError(`No response from ${url} after ${timeoutMs / 1000} s`)), timeoutMs);
    const forwardAbort = () => ctrl.abort(signal.reason);
    signal?.addEventListener('abort', forwardAbort, { once: true });
    try {
      const res = await fetch(url, { signal: ctrl.signal, cache: 'no-cache' });
      if (!res.ok) throw new HttpError(res.status, url);
      return await res.text();
    } catch (err) {
      if (signal?.aborted) throw signal.reason;                       // the user cancelled: stop now
      const error = ctrl.signal.reason instanceof TimeoutError ? ctrl.signal.reason : err;
      const retryable = error instanceof TimeoutError || error instanceof TypeError
        || (error instanceof HttpError && error.status >= 500);
      if (!retryable || attempt >= retries) throw error;
      onRetry?.(attempt + 1, error);
      await sleep(400 * 2 ** attempt, signal);                         // 400 ms, 800 ms, …
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', forwardAbort);
    }
  }
}

const ALLOWED_EXTENSIONS = new Set(['.log', '.txt']);
export const MAX_FILE_BYTES = 10 * 1024 * 1024;

/** Returns a readable problem, or null if the file is acceptable. */
export function validateFile(file) {
  if (!file) return 'No file was selected.';
  const dot = file.name.lastIndexOf('.');
  const ext = dot >= 0 ? file.name.slice(dot).toLowerCase() : '';
  if (!ALLOWED_EXTENSIONS.has(ext)) return `"${file.name}" is not a .log or .txt file.`;
  if (file.size === 0) return `"${file.name}" is empty.`;
  if (file.size > MAX_FILE_BYTES) return `"${file.name}" is ${(file.size / 1048576).toFixed(1)} MB; the limit is 10 MB.`;
  return null;
}

/**
 * Parse a whole log into `store` in chunks. Between chunks we yield, so the progress bar
 * moves and the Cancel button still works on a 20,000-line file.
 */
export async function parseTextAsync(text, store, { chunkSize = 2000, onProgress, signal } = {}) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += chunkSize) {
    signal?.throwIfAborted();
    const end = Math.min(i + chunkSize, lines.length);
    for (let j = i; j < end; j++) {
      try {
        const rec = parseLine(lines[j], j + 1);
        if (rec) store.add(rec);
        else store.ignoredLines++;                                   // blank line or # comment
      } catch (err) {
        if (!(err instanceof ParseError)) throw err;                 // a real bug: don't hide it
        store.addMalformed({ line: j + 1, text: lines[j], error: err.message, code: err.code });
      }
    }
    onProgress?.(end / lines.length, end);
    await yieldToBrowser();
  }
  store.linesRead += lines.length;
  store.ensureSorted();
  return store;
}

/* ---------- Simulated threat-intel API ---------- */

const intelCache = new Map();   // ip -> result (successes only, so failures are retried)
let feedPromise = null;         // the feed file is downloaded once and shared

async function lookupOne(ip, { simulateOutage, signal }) {
  if (intelCache.has(ip)) return intelCache.get(ip);
  await sleep(150 + Math.random() * 450, signal);                     // network latency
  if (simulateOutage) throw new Error('Threat-intel service unavailable (HTTP 503, simulated)');
  feedPromise ??= fetchText('data/reputation.json', { retries: 1, timeoutMs: 4000 })
    .then((text) => JSON.parse(text))
    .catch((err) => {
      feedPromise = null;                                               // allow a later retry
      throw err;
    });
  const feed = await feedPromise;
  const value = feed[ip] ?? { score: null, tags: [] };
  intelCache.set(ip, value);
  return value;
}

/**
 * Look up many addresses, 4 at a time. Promise.allSettled means one failure never
 * cancels the others: each address gets its own {status:'ok'} or {status:'error'}.
 */
export async function lookupReputationBatch(ips, { simulateOutage = false, signal, onProgress, batchSize = 4, timeoutMs = 2000 } = {}) {
  const results = new Map();
  for (let i = 0; i < ips.length; i += batchSize) {
    signal?.throwIfAborted();
    const batch = ips.slice(i, i + batchSize);
    const settled = await Promise.allSettled(
      batch.map((ip) => withTimeout(lookupOne(ip, { simulateOutage, signal }), timeoutMs, `Threat intel timed out for ${ip}`)),
    );
    settled.forEach((s, k) => {
      results.set(batch[k], s.status === 'fulfilled'
        ? { status: 'ok', value: s.value }
        : { status: 'error', reason: s.reason?.message ?? String(s.reason) });
    });
    onProgress?.(Math.min(i + batchSize, ips.length), ips.length);
  }
  signal?.throwIfAborted();
  return results;
}
