# Lab 2 · Context-aware incident page

**Domain (one line):** NEXUS//SENTINEL, a hardened-authentication service. This page is the incident report for **INC-1142, a credential-stuffing burst**, read by two kinds of user: the **account owner** whose account was attacked, and a **SOC analyst** investigating it.

Built with **HTML5 + Tailwind CSS v4 only. There is no JavaScript**: no `<script>`, no `onclick`, no JS library. Every interaction uses radio buttons, checkboxes, `<details>`, `popover` and `#links`, read by CSS pseudo-classes.

## Run it
```
npm.cmd install
npm.cmd run build      # compiles src/input.css -> styles.css
```
Open `index.html` through **VS Code Live Server** (or any web server). Opened straight from disk (`file://`), Chrome blocks the caption file, so the captions would not appear.

## Files
| File | What it is |
|---|---|
| `index.html` | The page |
| `src/input.css` | My CSS source (Tailwind theme + all context logic, commented by context) |
| `styles.css` | Compiled Tailwind output (what the page loads) |
| `captions/briefing-en.vtt` | WebVTT captions, two voices (`<v Sentinel>`, `<v Analyst>`) |
| `media/briefing.mp4`, `media/briefing-poster.jpg` | 44-second briefing video (0.4 MB) and its poster |
| `media/evidence-wide.webp`, `media/evidence-closeup.webp` | `<picture>` art direction: full dashboard vs close-up of the attack spike |

## Context matrix (Part A)
_Drafted with Claude Code on 2026-11-26. Student review: ☐ (tick after reading and editing each row in your own words)._

| # | Context | How the page detects it | What changes on the page | Why this helps this user | What I rejected and why |
|---|---|---|---|---|---|
| 1 | **Viewport:** account owner on a phone, just tapped the "suspicious sign-in" alert | `@media (width < 40rem)` + `body:has(#role-owner:checked)` | "Secure your account" moves to the top; the video drops to the end; the evidence image swaps to a **close-up of the spike** via `<picture>` | They came to act, on a small screen, maybe on mobile data. The action comes first, and the video only downloads if they press play (`preload="none"`) | Hiding the video on phones: some owners want the explanation, and it costs nothing until played |
| 2 | **Viewport:** phone held sideways (very short screen) | `@media (orientation: landscape) and (height < 30rem)` | Sticky header stops being sticky | A sticky header would cover about a third of a 360 px tall screen | Shrinking the header text: it would still steal height and get hard to read |
| 3 | **Input:** analyst with a mouse vs owner on touch | `@media (hover: hover) and (pointer: fine)` / `@media (hover: none)` | Mouse: source IPs stay hidden until the event is hovered or focused, so the list scans faster. Touch: IPs always shown, the hover hint is removed, tap targets are at least 48 px | Touch has no hover, so hover-only information would be **lost**, not just hidden | Tooltips: they don't work on touch and are hard to reach with a keyboard |
| 4 | **Preference:** reduced motion | `@media (prefers-reduced-motion: reduce)` (and `no-preference` for the motion) | The pulsing "ACTIVE INCIDENT" dot becomes a **solid double ring with bold text**; the radar sweep, scroll reveals and smooth scrolling are removed | Urgency must still be obvious without movement, which can make some people dizzy | Removing the beacon entirely: the owner would lose the "this is still active" signal |
| 5 | **Preference:** bright office / low vision | `@media (prefers-color-scheme: light)`, `@media (prefers-contrast: more)` | Light theme tokens; under more contrast: thicker borders, muted text becomes full-strength, and severity labels become **filled** so severity never depends on colour alone | Readability in daylight; users who can't separate red from amber still read CRITICAL/MEDIUM | A manual theme toggle: it needs JS or duplicated markup, and the OS setting already says what the user wants |
| 6 | **Output:** owner prints a record | `@media print` + `@page { size: A4 }` | Becomes a **2-page incident record**: nav, video, image and decoration hidden; step 1 shows only the chosen answer; the ticked checklist prints; link URLs print after each link; a signature line appears | Owners keep it with account-recovery notes, and support staff may ask for it | Printing the raw log: noise for an owner, and it pushed the record to 5 pages |
| 7 | **Domain:** who is reading, and how far the owner has got | `:has()` on the role radios and the checklist | Owner sees plain words and one action; analyst sees indicators (T1110.004, source, window) and the raw log, and the owner flow moves to the end. When all three actions are ticked, the hero beacon turns green: **ACCOUNT SECURED** | The same incident means different things to these two people. The green beacon gives the owner closure | Two separate pages: the incident facts would be duplicated and drift apart |
| 8 | **Domain:** nothing reviewed yet | `.notes:empty::after` | An empty notes list explains *why* it's empty | An empty box looks broken; the text tells the owner a human hasn't reviewed it yet | Hard-coding a "no notes" `<li>`: then the list is never truly empty when real notes arrive |

## Media queries used (10, across 4 categories)
Viewport: `(width < 40rem)`, `(width >= 64rem)`, `(orientation: landscape) and (height < 30rem)` · Input: `(hover: hover) and (pointer: fine)`, `(hover: none)` · Preference: `(prefers-reduced-motion: reduce)`, `(prefers-reduced-motion: no-preference)`, `(prefers-color-scheme: light)`, `(prefers-contrast: more)` · Output: `print`. Range syntax: `(width < 40rem)`, `(width >= 64rem)`, `(height < 30rem)`, and in `<source media>`.

## Selector map
| Selector | Where | Why | Simpler option I didn't use |
|---|---|---|---|
| `:has()` | `body:has(#role-analyst:checked)`, `#secure:has(#q1-notme:checked)`, `.choice:has(input:checked)` | Lets a choice anywhere change the whole page or a whole card | Sibling `~` selectors: they force the input to sit right before what it controls |
| `:checked` | role radios, step-1 radios, checklist | Stores the user's choice without JS | — |
| `:not()` | `#secure:not(:has([name="q1"]:checked))`, `:not(:has(input:not(:checked)))` | "No answer yet" and "every box is ticked" | Extra hidden checkboxes |
| `:focus-visible` | global focus ring | Ring for keyboard users, not on mouse clicks | `:focus` (shows rings on every click) |
| `:focus-within` | `.choice`, `.check`, `.event` | Rings the whole card when its small input has focus; reveals the IP when an event is tabbed to | Styling only the tiny checkbox |
| `:hover` | nav, buttons, cards, events | Mouse feedback; only *needed* inside the `hover: hover` query | — |
| `:target` | `.panel:target` | Marks the section you jumped to from the nav | — |
| `:empty` | `.notes:empty` | Empty state for analyst notes | A hard-coded placeholder item |
| `:is()` / `:where()` | severity colours, event fields; `:where(.choice, .check) input` | Shorter selectors; `:where()` adds zero specificity, so it's easy to override | Repeating each selector |
| `:nth-child(odd of .event)` | timeline stripes | Stripes only real events, even if other items are added | `:nth-child(odd)` (breaks when non-events are added) |
| `:popover-open` | glossary | Styles the glossary only while open | — |
| `::cue`, `::cue(v[voice="…"])` | captions | Readable caption box; **Sentinel = cyan, Analyst = green** | Default captions |
| `::before` | `[data-severity]::before`, `.step-title::before`, `.event .ip::before` | Turns `data-severity` into a visible label; numbers steps with `counter()` | Typing the label and number into every item by hand |
| `::after` | `.progress-count::after` ("N of 3 done" via counters), `.notes:empty::after`, printed URLs, `:target` marker | Adds meaning: progress, empty state, printed links | — |
| `::marker` | useful links, transcript summary | Brand-coloured bullets | Custom bullet images |
| `::selection` | global | Highlighted text matches the brand | — |
| `::backdrop` | glossary popover | Dims the page behind the glossary | — |

## Challenges (Part C)
- **C1 · No-JS multi-step flow:** step 1's answer ("not me", "was me", "not sure") decides which panel step 2 shows. Step 3 unlocks only when step 2 is complete. Built with `:checked` + `:has()`.
- **C2 · Print-ready document:** a 2-page A4 incident record with hidden media and nav, printed URLs, page-break control and a signature line.
- _Also done (extra):_ **C4 · Speaker-aware captions**, with two voices in the `.vtt` styled differently using `::cue(v[voice])`.

## Media credits
All media are my own: the video and poster were made for this lab (slides drawn with Python/Pillow, narration from Windows' built-in speech voices "Zira" for Sentinel and "David" for Analyst). The captions file was written for this video. The evidence images are screenshots of my own Lab 1 NEXUS//SENTINEL dashboard (synthetic data). Total size is about 0.6 MB without `node_modules`.

## Browser notes (reference: latest Chrome)
- **Scroll-driven animations** (`animation-timeline: view()` / `scroll()`) for section reveals and the progress bar: Chrome and Edge only. Firefox and Safari skip them through `@supports`, and the content stays fully visible.
- **`::cue(v[voice="…"])`** is not fully supported in Firefox, so both voices may show in the same colour there.
- `:has()`, `popover`, range syntax and `:nth-child(… of …)` work in current Chrome, Firefox and Safari.
- Captions need the page served over http (Live Server or GitHub Pages), not `file://`.
- Note on the brief: the rules say "Tailwind CSS only" while the final checklist says "no CSS framework". I followed the hard rule (Tailwind). Context logic is written as plain CSS inside the Tailwind source so each selector is readable in the walkthrough.

## AI usage log
| Tool | What I asked (one line) | What I kept | What I changed or rejected, and why |
|---|---|---|---|
| Claude Code (Opus 5.5) | Build Lab 2 for my NEXUS//SENTINEL domain from the brief, quickly | Page structure, role switch, C1 flow, print record, media pipeline, captions | Removed two selectors it first wrote that did nothing (see below); fixed the timeline grid and the print length after testing |
| _(add your own rows as you change things)_ | | | |

**One wrong / unsuitable AI suggestion:** the first version of the step-3 logic contained `#secure:has(.unlocked:is([style], *)) .step-final { }` and `.step-final:has(.unlocked[style*="block"]) .locked`. These try to detect whether CSS has shown an element by reading its `style` attribute, but CSS rules never write to that attribute, so the selectors could never match. They were removed and replaced by repeating the real conditions (`:has(#q1-notme:checked)` + "no unticked box"). A second bug was found in print preview: the raw analyst log still printed because a later `!important` rule for `.analyst-only` overrode the rule hiding it.
