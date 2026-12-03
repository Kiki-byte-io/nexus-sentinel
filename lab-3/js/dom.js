/**
 * dom.js — small helpers for building the page safely.
 *
 * Log lines are written by whoever sends requests to the server, so they are
 * UNTRUSTED. el() only ever creates text nodes for content (never innerHTML),
 * which is why the probe user-agent "<img src=x onerror=alert(1)>" is shown as text.
 */
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value == null || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key === 'dataset') Object.assign(node.dataset, value);
    else if (key === 'text') node.textContent = value;
    else node.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

/** 16:38:02 (logs are in UTC, so we show UTC). */
export const fmtTime = (ts) => new Date(ts).toISOString().slice(11, 19);
export const fmtRange = (a, b) => `${fmtTime(a).slice(0, 5)}–${fmtTime(b).slice(0, 5)}`;
export const fmtNum = (n) => Number(n).toLocaleString('en');

/** Run `fn` only after calls stop for `ms` (used for typing and live updates). */
export function debounce(fn, ms) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}
