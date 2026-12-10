# Lab 3 · AI usage log

**Tool:** Claude Code (model: Claude Opus 5.5) in VS Code.
**Rule for this log:** every entry is a real exchange. Prompts are quoted (long ones shortened, with the cut marked `[…]`); nothing has been reconstructed after the fact. "Me" means the student.

## How to add an entry
| Field | What to write |
|---|---|
| # / date | Entry number and the date (YYYY-MM-DD) |
| My prompt | Exact words, or a shortened quote marked `[…]` |
| AI suggested | What it proposed or produced |
| Kept | What I accepted unchanged |
| Problem found | What was wrong, unsuitable, or limited |
| How found | Test name, screenshot, measurement, or my own review |
| My change / decision | What I changed, rejected, or decided |
| Evidence | Test names, files, screenshots |

---

## Entry 1 · 2026-12-03 · First build
**My prompt:** "now its lab3 time-" followed by the full Lab 3 brief, pasted.

**AI suggested:** the domain (a sign-in log analyser for my Problem 31), the data model (array + Maps + Sets), five sliding-window detectors, an explainable risk queue, async loading with timeout, retry and cancel, chunked parsing, a simulated threat-intel API, live mode, synthetic logs, and unit and browser tests.

**Kept:** the overall design, `textContent`-only rendering, atomic loads, `Promise.allSettled`, and O(n) windows.

**Problems found while testing the first build, all fixed:**

| Problem | How found | Change |
|---|---|---|
| The stuffing detector flagged the office VPN as an attack | Unit test "office login rush is NOT reported" failed | Recovery check shared by stuffing and spray |
| The window counted 46 attempts where the scenario has 54 | Compared with the known scenario | Window extended to every event still inside it |
| CSS `display` overrode the `hidden` attribute (progress bar and Retry never hid) | Screenshot review | Global `[hidden]` rule |
| Live-mode attack burst purely random, so a demo could show nothing | Browser test | First burst on the 8th tick |
| `node --test tests/` fails on Node 24 | Running it | Script names the file |
| "Only 0 of them…", "1.0 time(s)" | Reading the output | Reworded |
| Outage message ignored cached results | Screenshot review | Message explains the cache |

## Entry 2 · 2026-12-03 · Engineering and rubric audit
**My prompt (shortened):** "# NEXUS//SENTINEL LAB 3 — COMPLETE ENGINEERING + UI/UX AUDIT […] Verify all metrics mathematically. Verify that authentication success rate uses authentication attempts rather than all event types. Verify that risk scores are deterministic and explainable. […] DO NOT modify source files yet."

**AI suggested:** a design-system comparison, a UI/UX audit, a rubric audit, a defect report and a prioritised plan (P0, P1, P2).

**Verified, no change needed:** an independent Python recount of the raw log matched every metric: 592 events, 6 rejected, 245 failures, 204 successes, 104 addresses, 81 accounts. The success rate of 45.4% uses attempts only (204 ÷ 449); dividing by all events would give 34.5%.

**Defects confirmed with crafted scenarios:**

| ID | Defect | Scenario |
|---|---|---|
| A | A bot breaking 4 of 12 accounts on a retry was labelled a "benign login rush" (score 20, Watch) | 12 accounts, python-requests, second password 5 s later |
| B | Successful sign-ins with no earlier failure were ignored; the text said "None of them signed in" and severity stayed High | 3 accounts succeed on the first try |
| C | "Show these 3 events" (MFA fatigue) displayed 5 rows, and could show 0 if a type filter was set | Sample day |
| D | Score reasons summed to 115 but displayed 100, unexplained; the same failures counted three times | Sample day |
| E | Ignored MFA pushes, and many pushes followed by one approval, were not detected | 6 pushes, never answered |

**One AI suspicion was disproved:** a slow attack (20 accounts × 3 attempts over 25 min) *was* detected, so it was dropped from the report.

**Also flagged:** Lab 2 and Lab 3 had drifted from Lab 1's design tokens. And the requested "acid green = benign" contradicted Lab 1's own rule ("acid green never means safe").

## Entry 3 · 2026-12-03 · My decisions and my correction to the AI's fix
**My prompt (shortened):** "Keep Lab 1's original colour semantics. […] Approved: the tabbed analyst workstation. […] IMPORTANT CORRECTION TO P0-1: Do not implement an overly simplistic rule where MFA success automatically establishes that an authentication was legitimate. Distinguish: Successful authentication. MFA completion. Confirmed compromise. Suspicious authentication patterns. […] do not claim that every successful authentication proves compromise."

**AI suggested (in the audit):** fix A by treating a burst as benign *only if the successes passed MFA and there was no automated tool*.

**My decision: rejected as too simplistic.** MFA completion is not proof of legitimacy: a tired user can approve a push prompt, and an attacker may already hold a second factor. So this is the **unsuitable AI suggestion** for this lab.

**Implemented instead** (`detect.js` `assessBurst()`):
- three explainable attack indicators: automated-tool user-agent; a success less than 10 s after a failure; more than half of the successes skipping MFA;
- a burst is "benign" only with **no** indicators **and** more than 20% of the failing users recovering. The verdict lists its checks and says *"not proof"*;
- any success during an attack is named, and with indicators present it is raised to **Critical: "possible account takeover, verify with the owners"**;
- the "Likely compromise" text was reworded from "Treat the account as compromised" to "strongly suggests… but logs alone cannot prove it".

The synthetic dataset was **not** changed: the office rush already passes the new checks (no tools, fastest recovery 26 s, 87% of sign-ins with MFA).

## Entry 4 · 2026-12-03 · Phase 1 implementation and verification
**Changed:** `js/detect.js`, `js/risk.js`, `js/query.js`, `js/main.js`, `tests/core.test.mjs`, `README.md`, this file.

| Defect | Fix | Regression test(s) | Result |
|---|---|---|---|
| A | Indicator-based `assessBurst()` | "P0-1: automated stuffing with successful retries is NOT a login rush"; "P0-1: machine-speed retries are an attack indicator…"; "P0-1: the office rush stays benign…"; "P0-1: … never reported as a confirmed compromise" | Pass |
| B | All successes during the burst are counted, named and added to the evidence | "P0-2: first-try successes … raise severity"; "P0-2: stuffing with no success stays high…" | Pass |
| C | `filterRecords()` with an evidence Set; `focusEvents()` resets the other filters | "P0-3: evidence filter returns exactly…"; "P0-3: MFA-fatigue evidence is the 3 denials…"; browser check: all 6 findings show exactly N rows after a conflicting filter | Pass |
| D, E | Scheduled for Phase 2 | Recorded as `todo` tests | Pending |

**Before/after evidence:** before the fix, scenario A was "SUPPRESSED login-rush … score 20 Watch"; afterwards it is "FINDING critical credential-stuffing … score 80 Block". Scenario B went from "high … None of them signed in afterwards" to "critical … 3 accounts signed in … (3 on the first try; 3 without MFA)". The MFA evidence went from 5 rows to 3.

**Unit tests:** 20 pass, 0 fail, 2 todo. **Browser run:** all checks pass, zero console errors.

## Entry 5 · 2026-12-03 · Theme switch (suggestion drafted with ChatGPT)
**My prompt:** a theme-switch brief I drafted with ChatGPT and pasted in: three themes (Dark "original", Light "clean analyst UI", Cyberpunk "Y2K neon mode"), a segmented switch at the top right, CSS variables, `localStorage` persistence, readable contrast and visible focus in every theme, *"Make sure Chart.js charts update their colours when the theme changes"*, and *"Critical alerts must remain unmistakably critical in every theme"*.

**Kept:** three themes, a token-based system, persistence, a top-right segmented control, Dark as the default, and critical always unmistakable.

**Problems found in the suggestions, and my changes:**

| Suggestion | Problem | How found | Change |
|---|---|---|---|
| "Make sure Chart.js charts update" | Lab 3 has no Chart.js. The chart is SVG coloured by CSS classes | `grep` of the code | Nothing to do: the chart follows the tokens automatically (verified: the failure-bar colour changes in each theme) |
| Light theme with "cyan accents" | `#22D3EE` on white is about 1.8:1, unreadable | Contrast script | Same meanings, darker hues (cyan-700 `#0E7490` etc.). The first light "selected" colour still failed (4.25:1 on raised buttons), so it was darkened to `#3F6212` (4.60:1) |
| Cyberpunk with "hot magenta" | Magenta next to crimson critical could blur "selected" and "critical" | Design review against Lab 1's rule "one meaning per colour" | Magenta is the *selected* colour in Cyberpunk only, and critical moves to a true red `#FF3B3B` with a glow |
| "Glowing borders" and chrome gradients everywhere | Conflicts with my own design brief ("avoid excessive glowing borders") | My review | Glow only on the primary action, the CRITICAL badge, hover and focus; chrome only on the wordmark |
| Loading the Cyberpunk font in `<head>` (my first implementation) | Module scripts wait for stylesheets, so on a slow network **the whole app waited for a font** | Browser test: radios unticked and the sample not loaded after 1.2 s | Font fetched only when Cyberpunk is first chosen; Dark and Light make no external request |
| Accessibility | Untested | Browser test | Real radio buttons (arrow keys work, 2 px focus ring); a corrupted saved value falls back to Dark |

**Also fixed while tokenising:** in Dark, white text on the crimson CRITICAL badge was about 3.6:1. It now uses dark text, as Lab 1's badge does.

**Evidence:**
- contrast script: 0 failures across 3 themes;
- theme browser test: each theme recolours the body, text, critical badge and chart; the choice persists after reload; arrow keys switch themes; corrupt value → Dark; no font request in Dark; 390 px with no sideways scroll; 0 console errors;
- full regression: 20 unit tests pass (2 todo), and all browser checks pass;
- screenshots 7–9 in `evidence/`.

## Entry 6 · 2026-12-09 · Phase 2 implementation and verification
**My prompt:** "committed, start Phase 2." The Phase 2 scope was the P1 list from the audit (Entry 2), plus defects D and E.

**Changed:** `js/parser.js`, `js/store.js`, `js/detect.js`, `js/risk.js`, `js/query.js`, `js/main.js`, `index.html`, `styles.css`, `tests/core.test.mjs`, `README.md`, this file. **New:** `js/investigations.js`.

| ID | Fix | Regression test(s) | Result |
|---|---|---|---|
| D | The score is a ledger: each event is counted once, and a total over 100 is shown as "Total 105, capped at 100" | "D: ledger total = sum of its reasons…"; "D: the same events are never counted twice…"; "D: scores and order are deterministic"; browser: every queue row adds up, and a pasted attack shows the cap | Pass |
| E | Each push is classified as denied, approved or ignored; a flood followed by an approval is Critical, never "confirmed" | "E: prompts that are ignored … are detected"; "E: a push flood followed by an approval is critical…"; "E: normal MFA use … is not flagged" | Pass |
| P1-3 | `reason`, `method` and `policy` are separate fields | "P1-3: reason, method and policy are separate fields" | Pass |
| P1-4 | Events table: 100 rows per page, expandable rows, a header that really sticks | "P1-4: paginate clamps the page…"; browser: 100 rows, Next/Previous, seven detail fields, focus kept | Pass |
| P1-5 | Investigation status and note per finding (create, read, update, delete), saved and validated; false positives leave the score | "P1-5: a finding marked false positive stops counting…"; two "P1-5: … investigation …" tests; browser: survives a reload, note shown as text | Pass |
| P1-7 | Processing panel: every line accounted for, rejections by reason, Retry | "P1-7: every rejected line has a reason code…"; browser: "602 = 592 + 6 + 4" and "22,946 = 22,936 + 6 + 4" | Pass |
| P1-8 | Only the newest load may update the page | Browser: Cancel during a slowed download, then Retry | Pass |

**Problems found during Phase 2:**

| Problem | How found | Change |
|---|---|---|
| Splitting `reason` broke a hidden dependency: the MFA check in `detect.js` read the sign-in method from `reason` | Searching for every reader of the old field before changing it | The check now reads `method` |
| The AI read a browser results file **from the day before**: the test driver had failed without writing anything | The file's timestamp did not match the run | The results file is deleted before every run, so a failed run can't pass as a stale one |
| The AI's progress report said "13 new regression tests"; the real number is 12 (10 new, plus the 2 former TODO tests) | Counting the `test(` lines | Corrected in the README (32 in total) |
| The first Phase 2 browser run reported 3 failures. None were app bugs: the test read the queue before threat intel arrived (without the +20 intel points no sample-day total is over 100); a local 3 MB load finishes (146 ms) before Cancel is pressed; and the browser asked for a missing `favicon.ico` (404) | Reading each failure's detail before changing anything | The test now waits for threat intel and expects the sample day's "Total 105, capped at 100"; it also pastes its own over-100 attack, and slows the network before Cancel. The page gets an empty inline icon, so no 404 is logged |
| **An AI conclusion that was wrong:** after the first failure above, the AI concluded "the sample day has no score over 100" and wrote a check for it. It passed only because it ran before threat intel arrived | A later screenshot of the sample day showing "Total 105, capped at 100" | The timing-dependent check was replaced by the one above, and this entry was corrected |
| In the events table, the Detail and User-agent headers used a different font from the sortable headers | Screenshot review (the automated checks had passed) | One CSS rule styles all headers |
| **Older bug, from the first build:** starting any load cancelled the threat-intel lookups. If that load then failed, the old data stayed on screen but its lookups never finished ("4 of 5 checked…" and "intel…" for good) | Screenshot review of the failed-load evidence; then a browser check that failed on the old code (still "4 of 5 checked…" after 8 s) | Lookups are cancelled only when new data replaces the old. The same check now passes |

**Evidence:** 32 unit tests pass, 0 fail; the Phase 2 browser run passes 38 of 38 checks with zero console errors; screenshots 10–14 in `evidence/`.

## Entry 7 · 2026-12-09 · Chrome Noir (Cyberpunk theme redesign, brief drafted with ChatGPT)
**My prompt (shortened):** "Lab 3 — Chrome Noir Theme Implementation Brief […] Implement a polished Chrome Noir visual theme […] as the Cyberpunk option […] metallic surfaces, cool silver typography, electric cyan accents, restrained acid-lime highlights […] Do not turn it into a generic neon gaming dashboard. […] Never use cyan, silver or lime as a substitute for security severity. […] Respect the system theme only if no user preference has been saved. […] Do not mark a test as passed unless it was actually executed."

**Kept:** the brief's palette as given (apart from one colour, below), cyan = interaction, lime = selected only, chrome gradients only on small details, glow only on focus / primary hover / the selected theme, Lab 1's fonts, the system-preference rule, and the three-theme switch with the same `localStorage` key. The old neon Cyberpunk (purple, magenta, a grid behind everything, Orbitron) was replaced.

**Problems found in the brief, and my changes:**

| Brief says | Problem | How found | Change |
|---|---|---|---|
| `--cn-text-muted #718196` for "supporting information" | 4.48:1 on panels and 3.98:1 on raised panels, below WCAG AA (4.5:1). Lab 3's muted colour is used for real text (labels, sub-lines, user-agents) | Contrast script, run on the brief's palette before writing any CSS | Muted text uses the brief's secondary colour `#A8B6C8` (7.67:1 or better); `#718196` appears only inside the metal gradients |
| "Verify Chart.js charts update" | Lab 3 has no Chart.js (same as Entry 5) | The code | Nothing to change: the SVG chart follows the tokens. The test reads the bar colours in each theme |
| "Use the existing project fonts" (Inter, Rajdhani, JetBrains Mono) | Lab 3 used system fonts; those three are Lab 1's | The code | The same Google Fonts request as Lab 1, made only when Chrome Noir is first shown. Dark and Light make no font request (tested) |
| Suggested `data-theme="cyberpunk"` | Renaming would discard every saved choice | My review | Kept `cyber` as the stored value; the label still says Cyber/Cyberpunk |

**Problems in the AI's own implementation, all found by testing:**

| Problem | How found | Change |
|---|---|---|
| **Chrome Noir hid severity borders.** The rule restyling card and button borders was more specific than the severity rules, so the critical KPI lost its crimson edge, Block buttons turned grey, and benign look-alikes would have lost their green edge | Screenshot review (the colour audit passed, because every colour was still a palette colour) | The theme restyles only the top, right and bottom borders, never the left, which carries severity. A new check reads 8 meaningful borders in every theme; it fails on a deliberately re-broken stylesheet and passes on the fix |
| HIGH / MEDIUM badges disappeared into the cards (same background colour) | Screenshot review | Badges use the inset colour and an outline in Chrome Noir |
| Switching theme animated every button from the old theme's colours, so for a moment the page showed both themes mixed | The colour audit found in-between colours such as `rgb(1, 209, 247)` | `theme.js` turns transitions off for two frames during a switch; the audit now runs 60 ms after a switch, shorter than any transition, and passes |
| The theme-switch focus ring was lime, the same colour as the selected segment | Reading the CSS against the brief ("cyan for focus") | Cyan focus ring in Chrome Noir |

**Also found:** the rebuilt contrast script is stricter than the one in Entry 5 and finds 2 Light combinations below 4.5:1 (amber 4.27:1 and orange 4.41:1 on the raised surface). The page never uses them as text, and the brief says not to redesign Light, so I left them and recorded them in the README.

**Evidence:**
- contrast script: 107 pairs; Dark 0 failures, Chrome Noir 0, Light 2 (unused, above);
- theme browser run: 48 of 48 checks pass, including the audit that every colour painted in each theme comes from that theme's tokens, keyboard switching and focus, 820 px and 390 px in all three themes, and zero console errors;
- regression: 32 unit tests pass; the Phase 2 browser run passes 38 of 38. The first-build browser suite was lost in a disk clean-up, so its main checks were rebuilt and run in Chrome Noir: 20 of 20 pass (outage and Retry, XSS probe, search and block-form validation, live detection, Esc cancel);
- screenshots 8, 9, 15 and 16 in `evidence/` (since replaced: see Entry 8).

## Entry 8 · 2026-12-09 · Cyberpunk redesigned from two reference images
**My prompt:** "make it kinda like this", with two screenshots: a black-and-acid-lime "cyber brutalism" web page (monospace capitals, `/01` section numbers, `+` corner marks, grid lines, hazard stripes) and a dark moss-green page with glass cards and soft lime glows.

**AI's reading of the request:** "it" = the Cyberpunk theme, so Chrome Noir (Entry 7) was replaced; Dark and Light were not touched. The AI said it would move the design elsewhere (a fourth theme, or Dark) if that was meant.

**Taken from the references:** near-black with moss-green glows, a faint grid, square glass panels, `/01` monospace capital headings, `+` corner marks, a lime block in the wordmark, lime corner ticks on KPIs, a solid lime primary button with a soft glow, uppercase monospace buttons, hazard stripes along the footer.

**Not taken, and why:**

| In the references | Problem for this app | Change |
|---|---|---|
| Lime used for everything, including "positive" data | Lab 1's rule (which I kept): *acid green never means safe*. Lime success bars would read as "safe" | Successful sign-ins in the chart are **sage**, success badges **emerald**; a test checks lime is never used for success |
| Photos, 3D heads, scanlines and glitch noise | No image assets; moving noise would break "nothing moves" and `prefers-reduced-motion` | Atmosphere from CSS gradients only; no animation |
| Glow on many elements | Too much glow competes with the CRITICAL badge | Glow only on the primary button, CRITICAL, LIVE and the selected theme (tested) |
| Moss-green colour throughout | A green tint everywhere could be confused with the success colour | The green stays in the background glows; panels are neutral near-black |

**Problems found while building it:**

| Problem | How found | Change |
|---|---|---|
| The first control-border colour was 2.97:1 against panels (3:1 needed) | Contrast script, run on the palette before writing CSS | Lightened to `#5E6D57` |
| KPI figures lost their fixed-width digits (the `font` shorthand resets `font-variant-numeric`), so numbers would shift in live mode | Theme test ("tabular numerals") failed | Restated `tabular-nums` |
| The test's colour audit crashed when the Google Fonts stylesheet had loaded (a cross-origin sheet can't be read) | The test run threw a `SecurityError` | The audit skips sheets it can't read |
| Section numbers had to become `/01` without changing Dark and Light | Design need | The number is wrapped in `<span class="sec-no">`; only Cyberpunk hides it and shows `/` + `data-n` |

**Evidence:** contrast 107 pairs (Dark 0 failures, Cyberpunk 0, Light the same 2 unused pairs); theme browser run 48 of 48; Phase 2 browser run 38 of 38; regression browser run 20 of 20 (in Cyberpunk); 32 unit tests pass; screenshots 8, 9, 15 and 16 in `evidence/`.

## Entry 9 · 2026-12-10 · Cyberpunk refinement and threat-intel count fix
**My prompts (summarised):**
1. After reviewing the Cyberpunk screenshots: keep the cyber-brutalist look, but improve the KPI hierarchy, the empty states (especially Findings), and navigation between Events, Findings and Triage. Make the detection settings less dominant. Keep Dark and Light unchanged. Show the proposal first.
2. Approval with one change: Triage and Findings at natural height, with internal scrolling only for Findings and only when there are many findings (no nested scrollbars on mobile). Fix the threat-intel count as a separate correctness fix. Capture Dark and Light baselines first, add regression tests, run every suite, and don't commit.

**What was built:** see README section 8, "Cyberpunk layout refinements", and section 6, "Threat-intel count".

**Decisions:**

| Question | Decision | Why |
|---|---|---|
| How to keep Dark and Light pixel-identical while the DOM changes | New elements are `.cy-only` (`display: none` outside Cyberpunk). Replaced sentences are wrapped in `.cy-hide`. KPIs keep their DOM order, and Cyberpunk reorders them with CSS `order` | Hidden elements take no space, so Dark and Light render exactly as before. A screenshot comparison shows this (below) |
| Findings scroll threshold | 9 or more findings, at 960 px or wider, done in CSS with `:has(> li:nth-child(9))` | Below 9, the page scroll and the nav are enough. On phones, a scroll area inside a scrolling page is hard to use |
| Which section is "current" when /02 and /03 sit side by side | Scrolling marks the first section under the header. A nav click or the Back link marks its own target until the user scrolls by hand | Otherwise clicking /02 would light up /03, because both start at the same height |
| Intel count | `intelCoverage()` counts the unique addresses in the current log that have a result | The cache deliberately outlives a load, so its size describes past logs, not the current one |

**Problems found while building it:**

| Problem | How found | Change |
|---|---|---|
| The Cyberpunk context line reused the class `kpi-sub`, so `.kpi-sub` in the Findings tile found the hidden Cyberpunk line, even in Dark | 2 Phase 2 checks failed (they read the "false positive excluded" line) | The Cyberpunk line uses only its own class, `kpi-ctx` |
| Secondary KPI figures had been muted | The theme check "neutral KPI figures are plain text colour" failed | They keep the text colour and are smaller instead |
| `:root[data-theme="cyber"] { scroll-padding-top }` has the same selector as the token block, so the contrast script read it as the Cyberpunk tokens and checked 0 pairs | Contrast run reported "cyber: 0 pairs" | Selector changed to `html[data-theme="cyber"]`. The script checks 37 Cyberpunk pairs again |
| The detector list followed the object order and printed "mfa fatigue" | Comparing it against the approved wording | An explicit order, and only a leading capital letter is lowercased |
| My first test drafts read `innerText`, which is affected by the CSS capitals, and assumed the large day has 9+ findings (it has 5) | First refinement run: 6 of 51 failed, all test errors | Tests compare `textContent` and lower the thresholds to get many findings |

**Mutation check:** with the intel fix removed, 4 refinement checks fail (the clean-log and cached-address checks, in all three themes). With it restored, all pass.

**Evidence:**
- Unit tests: 34 pass.
- Browser runs: Phase 2 38 of 38; theme 48 of 48; regression 20 of 20; Cyberpunk refinement 51 of 51.
- Contrast: Dark 0 failures, Cyberpunk 0, Light the same 2 unused pairs.
- Dark/Light screenshots before and after: 6 of 8 byte-identical. The 2 Light-with-data images differ only in the sticky table header row (antialiasing), which also varied between two runs of the same code before any change. Page heights are identical.
- Screenshots 17–20 in `evidence/`.
