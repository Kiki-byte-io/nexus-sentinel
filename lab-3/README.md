# Lab 3 · Sign-in Log Threat Analyser

NEXUS//SENTINEL · CSC413-8 Full-Stack Development · Problem 31: Hardened Authentication Service
Plain **HTML, CSS and JavaScript** (ES modules). No framework, no library, no build step. All data is synthetic.

## 1. The problem

An authentication service writes a line for every sign-in attempt. On a normal day that is thousands of lines, and the attacks hide among them:

| Attack | What it looks like in the log |
|---|---|
| **Brute force** | many failures on **one account** in minutes |
| **Credential stuffing** | **one address** trying **many accounts** fast, using passwords leaked elsewhere |
| **Password spray** | one address trying **one common password on many accounts**, slowly, to stay under lockout limits |
| **MFA fatigue** | repeated push prompts denied: the attacker already has the password |
| **Likely compromise** | many failures, then **a success**, from the same address and account |

A security analyst can't read 23,000 lines by hand. Simple counting also fails: at 09:00 the office VPN produces dozens of typos from one address, which *looks* exactly like a spray. The analyst needs a tool that **finds the patterns, ranks the addresses by risk, explains every ranking, and keeps working when data is messy or a service is down**.

### Requirements derived from that
1. Read logs from a file, a URL or pasted text, and survive malformed lines.
2. Index events by address and by account, so each detector reads only what it needs.
3. Detect the five patterns with adjustable thresholds, **without** flagging normal login rushes.
4. Rank addresses with a score whose every point has a written reason.
5. Never freeze the page on a big file; let the user cancel; handle network and service failures.
6. Treat log content as **untrusted** (attackers control the user-agent field).

## 2. Run it
- Open the `lab-3` folder with **VS Code Live Server** (right-click `index.html`, then **Open with Live Server**). Browsers block ES modules and `fetch()` on `file://`. If you open the file directly, a yellow banner explains this.
- Tests: `npm.cmd test` runs 12 unit tests with Node's built-in runner (no installs needed).
- Regenerate the sample logs: `npm.cmd run generate` (deterministic: same seed, same file).

| File | Purpose |
|---|---|
| `index.html`, `styles.css` | Page and styles |
| `js/main.js` | State, event handling, rendering |
| `js/parser.js` | Text line → event object (validation) |
| `js/store.js` | Data model: array + Maps + Sets |
| `js/detect.js` | Sliding-window detectors |
| `js/risk.js` | Explainable risk score (the enhancement) |
| `js/async.js` | fetch with timeout/retry/cancel, chunked parsing, threat-intel API |
| `js/query.js` | Search language (`ip:`, `user:`, `type:` …) |
| `js/dom.js` | Safe element builder, formatting, debounce |
| `js/synth.js` | Synthetic log generator (sample files + live mode) |
| `data/` | `sample-small.log` (598 lines), `sample-large.log` (22,942 lines), `reputation.json` |
| `tests/core.test.mjs` | Unit tests |
| `evidence/` | Screenshots |

## 3. Data modelling

| Structure | Where | Why this structure |
|---|---|---|
| **Object** per event `{line, ts, type, user, ip, reason, ua}` | `parser.js` `parseLine()` line 39 | One record = one fact; `ts` stored as a number so time maths is cheap |
| **Array** `records` | `store.js` line 13 | The source of truth, in time order: needed for windows, the chart and sorting |
| **Map** `byIp`: ip → stats | `store.js` | O(1) lookup of everything one address did; keys are strings that aren't known in advance |
| **Map** `byUser`: account → stats | `store.js` | Same, per account (brute force, MFA fatigue) |
| **Set** `users`, `failUsers` inside each IP's stats | `store.js` `add()` line 25 | "How many *different* accounts did this address try?" is `failUsers.size`, with duplicates ignored automatically |
| **Set** `EVENT_TYPES` | `parser.js` line 9 | Fast `has()` validation of the event type |
| **Map** `typeCounts` | `store.js` | Counts per event type for the KPIs |
| **Map** `inWindow` (account → count) | `detect.js` `densestDistinct()` line 86 | Counts distinct accounts *inside a moving time window*; delete when a count reaches 0 |
| **Set** `blocklist`, `allowlist` | `main.js` state | An address is either in a list or not; no duplicates possible |
| **Map** `reputation` (ip → result) and the intel cache | `main.js`, `async.js` | Remember lookups so they're not repeated |

**Supports change:** `LogStore.add()` updates every index in O(1). Live mode adds events one at a time with no rebuild. Out-of-order events set `sorted = false`, and `ensureSorted()` re-sorts only when needed. Blocklist, allowlist and threshold changes re-score instantly.

## 4. Data processing
- **Sliding windows** (`detect.js`, `densestWindow` line 75, `densestDistinct` line 86): two pointers move through time-sorted events, so each address or account is scanned **once** (O(n)), not compared pair by pair (O(n²)). 22,936 events load and analyse in about **130–150 ms** in Chrome.
- **Pattern identification** (`detectAll` line 189): five detectors (table in section 1). Each finding stores its evidence records, time range, accounts (Set) and a plain-English explanation.
- **Attack or login rush?** (`assessBurst` line 136, used by `classify` line 210). When one address fails on many accounts, the app keeps four things apart: a **successful sign-in**, **MFA completion**, **suspicious patterns**, and **compromise**, which it never claims, because logs alone can't prove it. It checks three attack indicators:
  1. an automated-tool user-agent;
  2. a sign-in succeeding less than 10 s after a failure (faster than a person can retype a password);
  3. more than half of the successes skipping MFA.

  A burst is judged a benign **login rush** only if there are **no indicators at all** *and* more than 20% of the failing users then signed in. The verdict lists the checks it passed and says it is not proof. Otherwise it is an attack, and if **any** account signed in from that address during the attack (on the first try or after a retry), the finding names those accounts. With indicators present it is raised to **Critical: "possible account takeover, verify with the owners"**. MFA counts as evidence, never as proof of legitimacy.
- **Filtering, searching and sorting** (`main.js` `filteredRecords` line 382, `query.js` `filterRecords` line 46): type filter, time-range filter (click a chart bar), "only risky addresses", sortable columns, and a small query language: `ip:198.51.100.17 type:fail python`. **"Show these N events"** on a finding shows exactly that finding's evidence records (a Set of the record objects) and resets the other filters, so the table always shows N rows.
- **Aggregation for the chart**: failures and successes per time bucket (1, 10 or 30 min, chosen from the time span), with bars marked where findings occurred.

## 5. Interactive functionality and event handling
| Event | Element | What happens |
|---|---|---|
| `click` | Load buttons | Async load (section 6) |
| `change` | File picker | Validates, then loads the file |
| `dragover` / `dragleave` / `drop` | Drop zone (line 503) | Highlight; `preventDefault()` stops the browser opening the file; warns if several files are dropped |
| `click` (**event delegation**, line 513) | `document` | ONE listener handles every Block / Allowlist / Unblock / Show-events / address button, even ones rendered later |
| `input` (debounced 200 ms, line 551) | Search | Re-filters 23,000 rows without lag; shows syntax errors |
| `change` | Type filter, "Only risky", settings sliders | Re-filter or re-analyse |
| `input` | Settings sliders | Live value label |
| `submit` (line 573) | Block form | Validates the IP, then blocks it |
| `click` | Table headers, chart bars | Sort; filter by time slot |
| `keydown` (line 634) | `document` | `/` focuses search; `Esc` cancels a load or clears the search |
| `unhandledrejection`, `error` (line 649) | `window` | Anything unexpected becomes a visible message |

### Incomplete, invalid or unexpected input
| Input | Behaviour |
|---|---|
| Malformed log lines (bad IP `198.51.100.300`, wrong date format, unknown event, missing user or src, truncated line) | Skipped, counted, and listed with line number and reason. The rest still loads |
| Nothing readable at all | Clear message with an example of a correct line |
| Empty paste / empty file | "The log is empty…" |
| Wrong file type, over 10 MB, binary content | Rejected with the reason |
| Several files dropped | Loads the first and warns |
| Invalid IP in the block form | Inline error, `aria-invalid`, focus returned to the field |
| IP already blocked, or allowlisted | Explained, not duplicated |
| Unknown search filter (`colour:`), empty value (`ip:`), impossible type (`type:banana`) | Readable error under the search box |
| Search longer than 200 characters | Truncated with a notice |
| Slider values out of range or not numbers (including saved settings) | Clamped by `sanitizeConfig()` with a warning |
| Corrupt or blocked `localStorage` | Defaults used, app keeps working |
| **HTML in a log field** (`ua="<img src=x onerror=alert(1)>"` is in the sample) | Shown as text. Every node is built with `textContent` via `el()` in `dom.js` line 8, never `innerHTML` |

## 6. Asynchronous behaviour
| Operation | Why it must not block | How (`async.js`) | Failure handling |
|---|---|---|---|
| **Download a log** `fetchText()` line 62 | Network time is unpredictable | `fetch` + `AbortController` | **Timeout** (8 s) → `TimeoutError`; **retries** network errors, timeouts and 5xx with back-off (400 ms, 800 ms); **does not retry 404**; user **cancel** stops immediately |
| **Parse a large log** `parseTextAsync()` line 105 | 23,000 lines block the main thread for about 250 ms in one go | Chunks of 2,000 lines; between chunks `await scheduler.yield()` (fallback `setTimeout 0`) so the progress bar paints and **Cancel/Esc** work | Parsed into a **new** store, swapped in only on success, so a cancelled or failed load never leaves half-updated data |
| **Threat-intel lookups** `lookupReputationBatch()` line 151 | A remote service: slow (150–600 ms each) and sometimes down | Batches of 4 with `Promise.allSettled`; each lookup wrapped in `withTimeout()` (2 s, line 46); successes cached in a Map | One failure never cancels the others. On outage, scores still work from log evidence and **say so**, and a **Retry** button appears. Tick "Simulate threat-intel outage" to demo |
| **Copy blocklist** | Clipboard API is async and can be refused | `await navigator.clipboard.writeText()` | If refused, the list is shown in a message instead |
| **Live mode** | Continuous data | `setInterval` adds events; analysis is debounced (600 ms) | New load or toggle stops it cleanly |

**Evaluation:** chunked parsing was chosen over a Web Worker. A Worker would keep parsing completely off the main thread, but its results (Maps and Sets inside a class) would have to be copied back, and the analysis needs them on the main thread anyway. At about 130 ms total for 23,000 events, yielding between chunks keeps the page responsive with much less code. A Worker becomes worth it at roughly 10× this size.

**How to demo failures:** "Try a missing file" (404, not retried); DevTools → Network → **Offline**, then load (network error, retried twice, then a clear message); "Simulate threat-intel outage", then load (degraded scores and Retry); "Load large day", then press **Esc** at once (cancel, previous data kept).

## 7. Intelligent enhancement: explainable triage queue
`risk.js` `scoreIps()` line 25 ranks every suspicious address 0–100 and recommends **Block** (≥ 70), **Rate-limit** (40–69) or **Watch**. Every point is a written reason: "+60 Likely compromise (critical)", "+15 99% of 121 attempts failed", "+10 Automated tool user-agent: hydra", "+20 Threat intel: 94/100".

Why it's necessary:
1. **Prioritisation:** findings alone are a flat list. An analyst needs "what do I block first?", and a combined score answers that.
2. **Trust:** a bare number can't be checked. Named reasons let the analyst disagree with a specific reason.
3. **Fewer false positives:** the login-rush check plus the **allowlist** (never auto-blocked; shown as "Allowlisted") stop the office VPN from being blocked. That would lock out staff, which is itself an outage.
4. **Reliability:** when threat intel is down, the score degrades gracefully and labels itself, instead of silently changing.
5. **Live:** in live mode, a new credential-stuffing burst (198.51.100.150) appears, is detected, looked up and ranked within seconds, with no reload.

## 8. Screenshots (`evidence/`)
1. `1-analysis-sample-day.jpg`: full analysis of the sample day
2. `2-live-mode-new-attack.jpg`: live mode detecting a new attack
3. `3-phone-390px.jpg`: phone width (no horizontal scroll)
4. `4-error-missing-file.jpg`: 404 handled
5. `5-threat-intel-outage.jpg`: degraded scoring during an outage
6. `6-search-validation.jpg`: invalid search input explained

## 9. Testing
- **20 unit tests, plus 2 marked TODO** (`npm.cmd test`): parser edge cases, every malformed sample line, out-of-order events, all five attacks detected, the office rush **not** flagged, risk ranking, the outage reason, allowlist, threshold changes, query errors, timeout, cancel and file validation. They also include **8 regression tests for the defects found in the audit** (see `AI-LOG.md`):
  - a breached attack is no longer called a login rush;
  - machine-speed retries count as an attack indicator;
  - the benign verdict lists its checks and says it is not proof;
  - no finding claims a confirmed compromise;
  - first-try successes are reported and raise severity;
  - a stuffing run with no success stays High;
  - "Show these N events" returns exactly N records;
  - MFA-fatigue evidence is the 3 denials.

  The 2 TODO tests record defects scheduled for the next phase: the score cap, and MFA pushes that were never answered.
- **Browser run** (Chrome, driven through the DevTools Protocol): every button and error path, the XSS probe (0 injected elements, no dialog), live detection, phone width, **zero console errors**, and for **every** finding, "Show these N events" shows exactly N rows even after a conflicting type filter was set.

## 10. AI tool usage
| | |
|---|---|
| Tool | Claude Code (model: Claude Opus 5.5), in VS Code |
| How it was used | Claude built the first version from the brief; I then asked for a full engineering and rubric audit, reviewed it, made the design decisions, and **corrected one of its proposed fixes** before it was implemented |
| Full log | **[`AI-LOG.md`](AI-LOG.md)**: every exchange, with my prompt, what the AI suggested, what I kept, the problems found, how they were found, my changes, and the evidence |

**One unsuitable AI suggestion and how I found out:** the AI's proposed fix for the login-rush flaw was *"treat a burst as benign only if the successes passed MFA and there was no automated tool"*. I rejected it as too simplistic: MFA completion is not proof that a sign-in is legitimate (push prompts can be approved by a tired user, and an attacker may already hold a second factor). I asked for the four ideas to be kept separate (successful sign-in, MFA completion, suspicious pattern, confirmed compromise) and for successes to be judged against the whole attack pattern. The implemented rule (section 4) uses several explainable indicators, never treats MFA as proof, and never claims a compromise is confirmed.

**What I kept and why:** `textContent`-only rendering (log data is attacker-controlled), parsing into a fresh store (atomic loads), `Promise.allSettled` for lookups (one failure mustn't cancel the rest), and the sliding windows (O(n)).

**Known limitations** (the logic is deterministic but heuristic):
- the thresholds and score weights are hand-set, not calibrated on real data;
- analysis is per address, so attacks spread across many addresses (botnets) are not linked;
- timestamps must be UTC (`Z`);
- IPv4 only;
- the threat intelligence is **simulated** (`data/reputation.json` plus artificial latency and outages), not a real feed.

_Student review:_ ☐ I have read every file and can explain each concept above in the demonstration.
