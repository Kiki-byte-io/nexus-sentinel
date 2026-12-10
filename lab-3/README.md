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
| **MFA fatigue** | repeated push prompts denied **or ignored**: the attacker already has the password. A flood followed by one approval is the worst case |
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
- Tests: `npm.cmd test` runs 34 unit tests with Node's built-in runner (no installs needed).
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
| `js/query.js` | Search language (`ip:`, `user:`, `type:` …), evidence filter, paging |
| `js/investigations.js` | The analyst's status and note per finding (create, read, update, delete; saved in the browser) |
| `js/dom.js` | Safe element builder, formatting, debounce |
| `js/theme.js` | Dark / Light / Cyberpunk theme switch (loaded in `<head>` so the theme applies before the first paint) |
| `js/synth.js` | Synthetic log generator (sample files + live mode) |
| `data/` | `sample-small.log` (602 lines: 592 events, 6 malformed, 4 comments), `sample-large.log` (22,946 lines), `reputation.json` |
| `tests/core.test.mjs` | Unit tests |
| `evidence/` | Screenshots |

## 3. Data modelling

| Structure | Where | Why this structure |
|---|---|---|
| **Object** per event `{line, ts, type, user, ip, reason, method, policy, ua, raw}` | `parser.js` `parseLine()` line 52 | One record = one fact; `ts` stored as a number so time maths is cheap. `reason` (why it failed), `method` (how it succeeded, the MFA evidence) and `policy` (which lockout rule fired) are **separate fields**, never one overloaded string. `raw` keeps the original line for the expanded row |
| **Array** `records` | `store.js` line 16 | The source of truth, in time order: needed for windows, the chart and sorting |
| **Map** `byIp`: ip → stats | `store.js` | O(1) lookup of everything one address did; keys are strings that aren't known in advance |
| **Map** `byUser`: account → stats | `store.js` | Same, per account (brute force, MFA fatigue) |
| **Set** `users`, `failUsers` inside each IP's stats | `store.js` `add()` line 29 | "How many *different* accounts did this address try?" is `failUsers.size`, with duplicates ignored automatically |
| **Set** `EVENT_TYPES` | `parser.js` line 9 | Fast `has()` validation of the event type |
| **Map** `typeCounts` | `store.js` | Counts per event type for the KPIs |
| **Map** `REJECT_REASONS` (code → label) and `rejectCounts` (code → count) | `parser.js` line 34, `store.js` line 22 | Every rejected line gets a reason code; the processing panel groups rejections by cause. The Map keeps the display order |
| **Map** `inWindow` (account → count) | `detect.js` `densestDistinct()` line 87 | Counts distinct accounts *inside a moving time window*; delete when a count reaches 0 |
| **Set** `used` (evidence records already scored) | `risk.js` `scoreIps()` line 66 | Each event earns points once: a second finding built from the same events is listed but not counted twice |
| **Map** `InvestigationLog` (finding id → `{status, note, updated}`) | `investigations.js` line 21 | The analyst's records: create, read, update and delete. A private field (`#entries`) so other code can only change it through validated methods |
| **Set** `dismissed()` | `investigations.js` line 43 | Ids of false positives, passed to `scoreIps()` so they leave the score |
| **Map** `findingsByRecord` (event → findings), **Set** `expanded` | `main.js` state | The expanded row lists the findings that use that event; which rows are open survives sorting and paging |
| **Set** `blocklist`, `allowlist` | `main.js` state | An address is either in a list or not; no duplicates possible |
| **Set** `THEMES` | `theme.js` | Validates the saved theme: anything else in `localStorage` (even injected text) is ignored, and the system setting is used instead |
| **Map** `reputation` (ip → result) and the intel cache | `main.js`, `async.js` | Remember lookups so they're not repeated |

**Supports change:** `LogStore.add()` updates every index in O(1). Live mode adds events one at a time with no rebuild. Out-of-order events set `sorted = false`, and `ensureSorted()` re-sorts only when needed. Blocklist, allowlist, threshold and investigation-status changes re-score instantly.

**Record manipulation (create, read, update, delete):** each finding has an analyst status (Open, Acknowledged, Resolved, False positive) and a note of up to 500 characters. Setting a status or saving a note creates or updates the record; setting it back to Open with no note deletes it. Records are saved in `localStorage` and **validated when read back** (`InvestigationLog.fromJSON()`): saved data can be edited by hand, so an unknown status, an over-long note or a malformed entry is skipped and counted, never trusted. Marking a finding a **false positive** takes it out of the Findings count and the risk score, and the ledger says so.

## 4. Data processing
- **Sliding windows** (`detect.js`, `densestWindow` line 76, `densestDistinct` line 87): two pointers move through time-sorted events, so each address or account is scanned **once** (O(n)), not compared pair by pair (O(n²)). 22,936 events load and analyse in about **130–150 ms** in Chrome.
- **Pattern identification** (`detectAll` line 221): five detectors (table in section 1). Each finding stores its evidence records, time range, accounts (Set) and a plain-English explanation.
- **MFA prompts** (`classifyPrompts` line 194): each push is classified as **denied**, **approved** or **ignored** (no answer before the next push, or within 60 s). Three or more rejected prompts (denied *or* ignored) in 10 minutes is MFA fatigue. If the flood ends with an **approval**, the finding is **Critical** and says the attacker *may* have got in; it never says "confirmed". A single push followed by an approval is normal use and is not flagged.
- **Attack or login rush?** (`assessBurst` line 137, used by `classify` line 242). When one address fails on many accounts, the app keeps four things apart: a **successful sign-in**, **MFA completion**, **suspicious patterns**, and **compromise**, which it never claims, because logs alone can't prove it. It checks three attack indicators:
  1. an automated-tool user-agent;
  2. a sign-in succeeding less than 10 s after a failure (faster than a person can retype a password);
  3. more than half of the successes skipping MFA.

  A burst is judged a benign **login rush** only if there are **no indicators at all** *and* more than 20% of the failing users then signed in. The verdict lists the checks it passed and says it is not proof. Otherwise it is an attack, and if **any** account signed in from that address during the attack (on the first try or after a retry), the finding names those accounts. With indicators present it is raised to **Critical: "possible account takeover, verify with the owners"**. MFA counts as evidence, never as proof of legitimacy.
- **Filtering, searching and sorting** (`main.js` `filteredRecords` line 580, `query.js` `filterRecords` line 46): type filter, time-range filter (click a chart bar), "only risky addresses", sortable columns, and a small query language: `ip:198.51.100.17 type:fail python`. **"Show these N events"** on a finding shows exactly that finding's evidence records (a Set of the record objects) and resets the other filters, so the table always shows N rows.
- **Paging and row detail** (`query.js` `paginate` line 75): the table shows 100 rows per page with Previous/Next, instead of stopping at the first 200. Any filter or sort change returns to page 1, and a page number past the end is clamped. The ▸ button on each row expands it to show the source line number, reason, method, policy, the full user-agent, the raw line and the findings that use the event. The header stays visible while the table scrolls.
- **Aggregation for the chart**: failures and successes per time bucket (1, 10 or 30 min, chosen from the time span), with bars marked where findings occurred.

## 5. Interactive functionality and event handling
| Event | Element | What happens |
|---|---|---|
| `click` | Load buttons | Async load (section 6) |
| `change` | File picker | Validates, then loads the file |
| `dragover` / `dragleave` / `drop` | Drop zone (line 747) | Highlight; `preventDefault()` stops the browser opening the file; warns if several files are dropped |
| `click` (**event delegation**, line 762) | `document` | ONE listener handles every Block / Allowlist / Unblock / Show-events / address / expand-row / page / Save-note / Retry-load button, even ones rendered later |
| `change` (**event delegation**, line 829) | `document` | ONE listener handles every finding's Status dropdown: saves it, re-scores, updates the KPIs, and returns focus to the same dropdown |
| `input` (delegated, line 850) | Note boxes | Keeps unsaved note text, so a live-mode re-render never wipes what the analyst is typing |
| `input` (debounced 200 ms, line 871) | Search | Re-filters 23,000 rows without lag; shows syntax errors |
| `change` | Type filter, "Only risky", settings sliders | Re-filter or re-analyse |
| `input` | Settings sliders | Live value label |
| `submit` (line 800) | Block form | Validates the IP, then blocks it |
| `click` | Table headers, chart bars | Sort; filter by time slot |
| `keydown` (line 861) | `document` | `/` focuses search; `Esc` cancels a load or clears the search |
| `change` | Theme switch (radio group, header) | Sets `<html data-theme>`, saves the choice; arrow keys move between themes |
| `storage` | `window` | A theme changed in another tab is followed here |
| `change` | `matchMedia('(prefers-color-scheme: light)')` | The system switched light/dark: followed only while the user has not chosen a theme |
| `unhandledrejection`, `error` (line 876) | `window` | Anything unexpected becomes a visible message |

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
| Saved investigation records edited by hand (unknown status, note over 500 characters, wrong shape) | Each bad entry is skipped and counted in a warning; the valid ones still load |
| Note longer than 500 characters | Not saved; the reason is shown and focus returns to the note |
| **HTML in a log field** (`ua="<img src=x onerror=alert(1)>"` is in the sample) | Shown as text. Every node is built with `textContent` via `el()` in `dom.js` line 8, never `innerHTML` |

## 6. Asynchronous behaviour
| Operation | Why it must not block | How (`async.js`) | Failure handling |
|---|---|---|---|
| **Download a log** `fetchText()` line 62 | Network time is unpredictable | `fetch` + `AbortController` | **Timeout** (8 s) → `TimeoutError`; **retries** network errors, timeouts and 5xx with back-off (400 ms, 800 ms); **does not retry 404**; user **cancel** stops immediately |
| **Parse a large log** `parseTextAsync()` line 105 | 23,000 lines block the main thread for about 250 ms in one go | Chunks of 2,000 lines; between chunks `await scheduler.yield()` (fallback `setTimeout 0`) so the progress bar paints and **Cancel/Esc** work | Parsed into a **new** store, swapped in only on success, so a cancelled or failed load never leaves half-updated data |
| **Threat-intel lookups** `lookupReputationBatch()` line 151 | A remote service: slow (150–600 ms each) and sometimes down | Batches of 4 with `Promise.allSettled`; each lookup wrapped in `withTimeout()` (2 s, line 46); successes cached in a Map | One failure never cancels the others. On outage, scores still work from log evidence and **say so**, and a **Retry** button appears. Tick "Simulate threat-intel outage" to demo |
| **Copy blocklist** | Clipboard API is async and can be refused | `await navigator.clipboard.writeText()` | If refused, the list is shown in a message instead |
| **Live mode** | Continuous data | `setInterval` adds events; analysis is debounced (600 ms) | New load or toggle stops it cleanly |

**Processing panel:** after every load it shows the source, status (Loading, Complete, Failed or Cancelled), size, load time and lines per second, and accounts for **every** line: "602 = 592 accepted + 6 rejected + 4 blank or comment", with the rejections grouped by reason. After a failure or a cancel, a **Retry load** button repeats the same load.

**Overlapping loads:** each load has its own `AbortController`. Starting a new load aborts the old one, and only the newest load may update the page (`isCurrent()` in `load()`, line 119). Before this fix, an older load that failed or was cancelled late could overwrite the newer load's status message. Threat-intel lookups for the data on screen are cancelled only when new data **replaces** it, not when a load starts: if the new load fails, the old data is still shown and its lookups still finish (before this fix they stopped at "4 of 5 checked…" for good).

**Threat-intel count:** the status line counts the **unique addresses in the current log** that have a result (`intelCoverage()` in `risk.js`). Before this fix it showed the size of the lookup cache, which also holds addresses from earlier logs. Loading the sample day and then a clean 2-address log kept showing "Threat intel: 5 addresses checked." When there is nothing new to look up, the line now describes the data on screen: "no risky addresses to check", or "1 address checked" for an address that was looked up earlier.

**Evaluation:** chunked parsing was chosen over a Web Worker. A Worker would keep parsing completely off the main thread, but its results (Maps and Sets inside a class) would have to be copied back, and the analysis needs them on the main thread anyway. At about 130 ms total for 23,000 events, yielding between chunks keeps the page responsive with much less code. A Worker becomes worth it at roughly 10× this size.

**How to demo failures:** "Try a missing file" (404, not retried); DevTools → Network → **Offline**, then load (network error, retried twice, then a clear message); "Simulate threat-intel outage", then load (degraded scores and Retry); "Load large day", then press **Esc** at once (cancel, previous data kept).

## 7. Intelligent enhancement: explainable triage queue
`risk.js` `scoreIps()` line 40 ranks every suspicious address 0–100 and recommends **Block** (≥ 70), **Rate-limit** (40–69) or **Watch**. Every point is a written reason: "+60 Likely compromise (critical)", "+15 99% of 121 attempts failed", "+10 Automated tool user-agent: hydra", "+20 Threat intel: 94/100".

**The score is a ledger.** The counted reasons always add up to the total shown under them. If the total goes over 100 it says so ("Total 105, capped at 100") rather than hiding the difference. The rules that keep it honest:
- the worst finding scores in full; each further finding adds 10 points only if it is built from **different** events (at most 20 extra), otherwise it is listed as "built from the same events, so not counted twice";
- "N different accounts targeted" is not counted again when it is already the basis of a stuffing or spray finding;
- a finding an analyst marked **false positive** is listed but scores nothing.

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
7. `7-theme-light.jpg`: Light theme
8. `8-theme-cyberpunk.jpg`: Cyberpunk theme (cyber-brutalist)
9. `9-themes-phone.jpg`: Cyberpunk and Light at phone width
10. `10-processing-panel.jpg`: line accounting and rejections by reason
11. `11-triage-false-positive.jpg`: a finding marked false positive leaves the score; an analyst note shown as text
12. `12-event-detail-row.jpg`: an expanded event row
13. `13-score-capped.jpg`: a ledger whose total (105) is over the cap
14. `14-failed-load-retry.jpg`: a failed load with Retry, previous data still shown
15. `15-cyberpunk-findings.jpg`: Cyberpunk triage queue and findings (severity colours unchanged)
16. `16-cyberpunk-tablet.jpg`: Cyberpunk at tablet width (820 px). Screenshots 15 and 16 were taken before the layout refinement.
17. `17-cyberpunk-empty.jpg`: Cyberpunk before loading: section nav, empty-state guidance, panels at natural height
18. `18-cyberpunk-kpis-nav.jpg`: Cyberpunk with the sample day: three primary KPIs with context lines, compact secondary row, nav counts
19. `19-cyberpunk-back-link.jpg`: evidence for one finding with "← Back to /03 Findings"; nav marks /05 Events
20. `20-cyberpunk-findings-scroll.jpg`: many findings scrolling inside the Findings panel (wide screen only)

### Themes
The header has a three-way switch: **Dark** (Lab 1's tokens), **Light** and **Cyberpunk** (a cyber-brutalist design). With no saved choice, the app follows the system setting (Light if the system prefers light, otherwise Dark) and keeps following it until the user picks a theme. The choice is saved in `localStorage` and applied before the first paint. Every colour in `styles.css` is a token, and a theme only changes the token *values*, never their meaning:
- cyan (`--accent`) means interaction;
- `--hl` means selected/active only;
- `--ok` means success;
- `--crit` means critical, always with a text label.

**Cyberpunk** is cyber-brutalist: near-black panels of translucent glass over a faint grid and soft moss-green glows, monospace capitals, "/01"-style section numbers, "+" marks on panel corners, a lime block in the wordmark and hazard stripes along the footer. **Lime** (Lab 1's acid green) marks what you can interact with or have selected: links, buttons, focus, the chosen theme. It **never means success**: successful sign-ins in the chart are sage, and success badges are emerald. Glow appears only on the primary button, the CRITICAL badge, the LIVE badge and the selected theme; nothing moves. Critical stays red, high orange, warnings amber, and every severity keeps its text label. The fonts are Lab 1's Inter and JetBrains Mono, downloaded only when Cyberpunk is first shown, so Dark and Light make no font request.

**Contrast:** a script reads every theme's tokens from `styles.css` and checks 107 text and UI pairs. Dark and Cyberpunk pass all of them. Light has 2 combinations below 4.5:1, amber (4.27:1) and orange (4.41:1) on the raised surface, which the page never uses as text. Cyberpunk's control border was first `#56644F` (2.97:1, under the 3:1 needed for controls) and was lightened to `#5E6D57` before use.

**Cyberpunk layout refinements** (Cyberpunk only; Dark and Light are unchanged, see section 9):
- **KPI hierarchy:** three primary tiles (Findings, Failed sign-ins, Success rate), each with a context line ("1 critical · 3 high · 1 medium", "of 449 attempts", "204 of 449"). Events, Addresses, Accounts and Load + analysis form one compact row below them.
- **Section nav:** a row under the header that stays on screen: /02 Triage n · /03 Findings n · /04 Activity · /05 Events n · /06 Settings. These are plain links, so they work with the keyboard. The section on screen has a lime underline and `aria-current`, and `scroll-padding` keeps headings clear of the sticky header.
- **Back link:** after "Show these N events", the evidence line offers "← Back to /03 Findings", which returns focus to that finding's button.
- **Settings summary:** detection settings start collapsed to one line, "WINDOW 5m · BF 10 · ST 8 · SP 15 · MFA 3 · CP 5", with "(changed)" next to any non-default value. **Adjust** (`aria-expanded`) opens the sliders. Live mode and Reset stay visible.
- **Empty states:** before a log is loaded, Findings lists the five detectors that are ready and links to /01 Load. A log with no attacks says "N events checked by 5 detectors: no attacks at the current thresholds" and links to the settings. Triage does the same. An empty chart is one line, not a blank box.
- **Panel heights:** Triage and Findings keep their natural height. Findings scrolls inside its panel only when it has 9 or more findings, and only at 960 px or wider. On phones nothing scrolls inside the page except the event table.

How it stays Cyberpunk-only: the new elements carry the class `cy-only` and are `display: none` outside Cyberpunk. Where Cyberpunk replaces a sentence, the original is wrapped in `cy-hide`. All other new rules start with `:root[data-theme="cyber"]`.

The activity chart is SVG coloured by CSS classes, so it switches theme automatically. Theme changes are instant: `theme.js` turns transitions off for two frames, so the page never shows a mix of two themes.

## 9. Testing
- **34 unit tests** (`npm.cmd test`): parser edge cases, every malformed sample line, out-of-order events, all five attacks detected, the office rush **not** flagged, risk ranking, the outage reason, allowlist, threshold changes, query errors, timeout, cancel and file validation. They also include **8 regression tests for the defects found in the audit** (see `AI-LOG.md`):
  - a breached attack is no longer called a login rush;
  - machine-speed retries count as an attack indicator;
  - the benign verdict lists its checks and says it is not proof;
  - no finding claims a confirmed compromise;
  - first-try successes are reported and raise severity;
  - a stuffing run with no success stays High;
  - "Show these N events" returns exactly N records;
  - MFA-fatigue evidence is the 3 denials.

  Phase 2 added **12 more** (the 2 former TODO tests are now real tests):
  - the ledger total equals the sum of its reasons, and the cap is reported (D);
  - the same events are never counted twice (D);
  - scores and order are deterministic (D);
  - a false positive stops counting, and the ledger says so;
  - ignored MFA prompts are detected (E);
  - a push flood followed by an approval is Critical but never "confirmed" (E);
  - normal MFA use is not flagged (E);
  - reason, method and policy are separate fields;
  - every rejected line has a reason code, and every input line is accounted for;
  - the investigation log creates, updates, deletes and validates records;
  - saved investigations survive a round trip, and corrupt entries are skipped;
  - paging clamps the page and reports the range.

  The Cyberpunk refinement added **2 more**:
  - the threat-intel count covers the current log's unique addresses, not the lookup cache;
  - the settings summary marks only the thresholds that differ from the defaults.
- **Browser run** (Chrome, driven through the DevTools Protocol): every button and error path, the XSS probe (0 injected elements, no dialog), live detection, phone width, **zero console errors**, and for **every** finding, "Show these N events" shows exactly N rows even after a conflicting type filter was set.
- **Phase 2 browser run (38 checks, all pass):** the processing panel's line accounting adds up for both samples; once threat intel has arrived, every queue row's counted points equal its total, the sample day's top address shows "Total 105, capped at 100", and so does a pasted attack; marking a finding false positive lowers the Findings count, and the status and an HTML-looking note survive a page reload (the note stays text); 100 rows per page, Next/Previous, sticky header; an expanded row shows all seven fields and keeps keyboard focus; a 404 shows Failed with Retry and keeps the old data, whose threat-intel lookups still finish; Cancel during a slowed download shows Cancelled, then Retry loads the large day; no sideways scroll at 390 px; zero console errors.
- **Theme browser run (48 checks, all pass):**
  - with nothing saved, the system setting is followed, including a live change; a saved choice wins over it; an invalid saved value falls back to the system theme; the choice survives a reload; switching never reloads the page;
  - in each theme, **every colour painted on the page comes from that theme's tokens**, and the critical badge, failure bars, finding markers, severity borders and Block/primary button borders keep their meaning;
  - Cyberpunk: its palette, a red KPI for a security state, **lime never used for success** (sage success bars, emerald success badges), Lab 1's fonts loaded only for this theme (and not in Dark), "/01" monospace headings, tabular KPI figures, corner marks, hazard stripes and glass panels, glow only where intended, no animation, lime hover states, a red Block hover, a lime row-hover bar, dimmed disabled buttons;
  - keyboard: a visible focus ring after Tab, arrow keys move between themes, and the switch shows its own focus ring;
  - no sideways scroll at 820 px and 390 px in all three themes; zero console errors.
- **Regression run (20 checks, all pass, in the Cyberpunk theme):** threat-intel outage (explained, scored from log evidence only, Retry) and recovery; the XSS probe (shown as text in the table and the expanded row, 0 injected elements, no dialog); three kinds of search error and a valid query; block-form validation (invalid, valid, duplicate); live mode detecting the new burst (198.51.100.150) and looking it up in threat intel; Esc cancelling a load; zero console errors.
- **Cyberpunk refinement run (51 checks, all pass):**
  - **Empty states:** before loading, the detector list and /01 links, a one-line chart placeholder, and panels not stretched.
  - **Settings:** collapsed by default with the exact summary line; Adjust and `aria-expanded`; "(changed)" marks and Reset; live mode works while collapsed.
  - **KPIs:** with the sample day, Findings first in a row of three, the four secondary figures on one line, and context lines that agree with the figures.
  - **Section nav:** counts equal the KPIs; click and keyboard Enter land below the sticky header and set `aria-current`; the nav stays visible further down; scrolling moves `aria-current`; exactly one link is current.
  - **Back link:** returns focus to the finding's own button, on screen.
  - **Threat-intel count:** a clean log after the sample shows "no risky addresses to check", and a log from an already-checked address shows "1 address checked". With the fix removed, 4 of these checks fail.
  - **Findings scrolling:** many findings (large day, lower thresholds) scroll inside Findings at 1366 px; nothing scrolls inside the page at 390 px except the event table; no sideways scroll.
  - **Dark and Light:** no Cyberpunk-only element is visible, the original texts, chart, sliders and KPI order are kept, and the intel fix applies there too.
  - Zero console errors.
- **Dark/Light pixel check:** full-page screenshots of Dark and Light, before and after loading the sample day, at 1366 and 390 px, taken before and after the refinement.
  - 6 of 8 are byte-identical.
  - The other 2 (Light with data, 1366 and 390 px) differ only inside the sticky table header row: text antialiasing on the sort buttons, and a 2 px rule. The 1366 px image also differed between two runs of the same code before any change, so this is how Chrome draws that sticky header, not a style change.
  - Page heights are identical in all 8.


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
- the threat intelligence is **simulated** (`data/reputation.json` plus artificial latency and outages), not a real feed;
- an investigation record is keyed by *kind + address + account* (`makeFinding()` in `detect.js`), not by log file. That keeps it stable when thresholds change, but a "false positive" mark also applies to the same pattern in a later log, and stays out of that log's score until it is reopened.

_Student review:_ ☐ I have read every file and can explain each concept above in the demonstration.
