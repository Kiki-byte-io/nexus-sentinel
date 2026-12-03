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
