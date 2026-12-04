# cyletter — stack evaluation (draft 0.1, 2026-10-17)

Inputs: HTML view is default (Outlook/eM Client/Eudora style); security and
encryption from day one; targets Linux + FreeBSD + Windows; Postfix/Dovecot
first, Google/Outlook compatibility layer later; author fluent in C# (.NET 10)
and Python (python-manatools).

Evidence is from web searches done 2026-10-17. Items marked **unverified**
must be tested on real machines before they drive a decision.

## 0. Decision (2026-10-18)

**Mageia Linux first; Python + python-manatools.** The author will implement
the missing manatools components, including the web backend work already in
progress. Sections below stay as the record of why and of what was set aside.
Spikes S1, S3 (partly), S5 are no longer blocking; see section 7.

## 1. The deciding constraint: HTML rendering

A mail client with HTML as default view lives or dies by its HTML widget, not
by its toolkit. Options:

| Engine | Linux | FreeBSD | Windows | Notes |
|---|---|---|---|---|
| QtWebEngine (Chromium) | yes | port `www/qt6-webengine` exists, but build failures/timeouts seen 2023-2026 on some arches | yes | Best fidelity, heavy (RAM, size). JS can be disabled per page. |
| WebKitGTK | yes | yes (ports) | poor | Good on Unix, not a Windows story. |
| WebView2 (Edge) | no | no | yes | Windows only. |
| litehtml / similar light engine | yes | yes | yes | Small, fast, weaker CSS. Fine for text-ish mail, poor for marketing mail. Needs binding. |
| Qt `QTextBrowser` | yes | yes | yes | Tiny HTML4 subset. Fallback only. |
| Servo embed | maybe | maybe | maybe | Immature **unverified**. |

Consequence: any plan must define an `HtmlView` abstraction with per-platform
engine, mandatory hardening: JS off, remote content off, no navigation, `cid:`
and `data:` handled by us, sanitise before render, sandboxed process.
Toolkits with no web view (Slint, Iced, egui) are poor fits. Avalonia has no
free first-class web view either.

## 2. How the references are built

- **Outlook classic (Windows):** UI and engine live in one process, but there
  is an internal pluggable layer: MAPI with store providers (PST/OST) and
  transport providers. So: logically layered, physically monolithic, not a
  reusable headless core. Add-ins via COM.
- **New Outlook:** the opposite direction. Native shell hosting WebView2; logic
  and most of the UI come from the Outlook-on-the-web service; REST instead of
  MAPI; no COM add-ins (Microsoft docs, Directions on Microsoft).
- **eM Client:** C#/.NET, Windows-first; support says no native Linux, run under
  wine. Public sources do not describe internal layering or IMAP library
  **unverified**. Do not assume it separates core and GUI.
- **Eudora:** C++ monolith, in-house MIME/IMAP, HTML via the OS browser
  component. Concept worth copying: plain UI, mailbox-centred.
- **Thunderbird:** XUL/HTML UI over C++/JS core, Rust being introduced for
  protocols. Slow in part because UI and core share one runtime.

Takeaway: none of them is a clean "headless core + thin GUI" model we can
copy. For cyletter that split is a design choice, justified by testability,
curses/TUI frontend, and future language swaps, not by industry precedent.

## 3. Candidates

### A. Python core + manatools GUI (Qt backend primary)
- Core libs: aioimaplib/imapclient or own, aiosmtplib, stdlib email,
  `sqlcipher3`, `cryptography`, `keyring`.
- manatools: own AUI layer, backends Qt (PySide6 >= 6.5), GTK4 (PyGObject),
  ncurses. **Windows support not documented**; GTK and curses backends are
  Unix-oriented. Realistic Windows target = Qt backend only.
- HTML pane: manatools has no HTML-view widget (**to verify**). Proposal: add
  `YHtmlView` to manatools: Qt = QtWebEngine, GTK = WebKitGTK, curses =
  html-to-text fallback. This is real work but benefits manatools.
- FreeBSD: PySide6 and PyGObject availability in ports **unverified**;
  QtWebEngine per table above.
- + Fastest to first working client; author knows stack; TUI for free.
- - Python GIL/startup, large-mailbox responsiveness depends on SQLite doing
  the heavy lifting; Windows packaging (PyInstaller/Nuitka) and code signing
  are extra; manatools abstraction adds a layer the HTML pane breaks anyway.

### B. Python core + PySide6 directly (no manatools)
- Same core. UI = Qt Widgets/QML. Removes the abstraction and any manatools
  Windows work. Loses free curses/GTK frontends.
- Keep `core` clean so manatools frontend can be added later.

### C. C# .NET 10 core + Avalonia
- MailKit/MimeKit (MIT) is the strongest IMAP/SMTP/MIME library in any
  language; SQLCipher via `Microsoft.Data.Sqlite` + SQLitePCLRaw bundle.
- Avalonia: Windows/Linux/macOS officially; **FreeBSD unconfirmed**, forum
  reports of failures. No free web view; WebView2/CEF wrappers per platform.
- + Best Windows story, good performance, single static-ish deployment.
- - FreeBSD likely second-class or broken; HTML pane is a per-OS integration.

### D. Rust core + Qt (cxx-qt) or Slint/Iced UI
- Core libs exist: `io-imap` (IMAP with IDLE, CONDSTORE/QRESYNC, SCRAM,
  OAUTHBEARER; from Pimalaya, the Himalaya CLI family), lettre, mail-parser,
  rusqlite + SQLCipher. Memory safety is attractive for a hostile-input
  parser (MIME, HTML).
- UI: Slint/Iced/egui have no HTML view; cxx-qt pulls Qt back in. FreeBSD
  support of the pure-Rust toolkits **unverified**.
- + Best security/perf profile for the core.
- - Slowest to develop here (author not fluent), UI story awkward.

### E. C++ Qt 6 (Widgets/QML)
- + Native, fastest, QtWebEngine in-process, best Windows/Linux/FreeBSD
  parity, mature (KMail-class). Qt licence: LGPLv3/GPL OK for open source.
- - Heaviest to write; author fluent in neither; memory-safety burden in
  parsers.

### F. Web UI shell (Tauri / local web app)
- HTML mail trivial; UI is a webview. Tauri uses WebView2 / WebKitGTK; FreeBSD
  workable via WebKitGTK **unverified**.
- - Smells like the Thunderbird-style heaviness the author wants to avoid;
  UX of dense list views in a web shell takes care.

## 4. Scoring (author-fluency weighted, FreeBSD tier-1)

| | Time to MVP | FreeBSD | Windows | HTML pane | Security profile | Fit |
|---|---|---|---|---|---|---|
| A Python+manatools | fast | likely | Qt only, to verify | needs new widget | medium | good |
| B Python+PySide6 | fastest | likely | good | QtWebEngine | medium | **good** |
| C C#+Avalonia | fast | doubtful | best | per-OS glue | good | good if FreeBSD dropped |
| D Rust core + UI | slow | unverified | ok | hard | best | later rewrite |
| E C++ Qt | slow | good | good | good | weaker | too costly |
| F Tauri | medium | unverified | good | trivial | good | against taste |

## 5. Recommendation

1. Build `cyletter.core` as a pure library with a stable, narrow API
   (async, no GUI imports). It is the asset that survives any frontend choice.
2. First frontend: **Qt via PySide6** (candidate B), written so that the
   screens are thin. Add the manatools frontend (candidate A) as a second
   frontend once manatools has a `YHtmlView` and a verified Windows story;
   this keeps manatools work off the critical path of getting mail on screen.
3. Keep C# as a fallback only if FreeBSD drops to "best effort". Keep Rust as
   a possible later core rewrite behind the same API (hardening MIME/HTML
   parsing).
4. Prototype first, decide on evidence. Spike list:
   - S1: PySide6 + QtWebEngine on FreeBSD (pkg), Windows, Linux: render a
     sanitised HTML mail with JS off; measure RAM/startup.
   - S2: `sqlcipher3` build/install on FreeBSD and Windows.
   - S3: manatools Qt backend on Windows (does it import and show a dialog?).
   - S4: IMAP against Dovecot: sync 100k messages with QRESYNC; time it.
   - S5: Avalonia hello-world on FreeBSD, only if C# stays on the table.

## 6. Open questions

1. Is FreeBSD tier-1 (blocks release) or best-effort? Biggest lever on C#.
2. Is it acceptable that the HTML pane forces QtWebEngine (Chromium) in the
   Python route, i.e. app weight comparable to a small browser?
3. Accept a light HTML engine (litehtml) for a lean build, with a "view in
   browser" button for complex mail?

## 7. Mageia-first consequences (2026-10-18)

### Packages already in Mageia 10 (urpmq on author's machine)
Present: `python3-manatools` (0.99.3, Qt subpackage installed), `sqlcipher`,
`python3-sqlcipher3`, `python3-pyside6-*` (6.10), `python3-qt6-webengine`,
`lib64qt6webenginecore6`, `webkit2gtk4.1`, `python3-gobject`,
`python3-keyring`, `python3-secretstorage`, `python3-cryptography`,
`python3-argon2-cffi`, `python3-nh3` (Rust Ammonia HTML sanitiser, strong
candidate), `python3-bleach`, `python3-lxml`, `python3-html5lib`,
`python3-html2text`, `python3-dnspython`, `python3-tomli-w`, `python3-pytest`.
Missing: `aioimaplib`, `imapclient`, `aiosmtplib`. Python 3.13.

So encryption (spike S2) and the Qt stack are already solved on the target
platform. Python is 3.13: stdlib `imaplib`/`smtplib`/`email`/`tomllib` only.

### IMAP/SMTP library decision (proposed)
Nothing async for IMAP is packaged. Options: (a) package aioimaplib/
imapclient/aiosmtplib for Mageia, (b) own IMAP client on `asyncio` +
`ssl`. QRESYNC/CONDSTORE/IDLE/MOVE coverage in existing libs is weak, so
proposal is (b): a small, fuzzed, well-tested protocol layer we control
(parser for literals, parenthesised lists, responses), SMTP via stdlib
`smtplib` in a worker thread or a thin async wrapper. Revisit if (b) stalls.

### HTML pane via the manatools web backend
The in-progress web backend changes the HTML-view problem:
- HTML mail can be shown in a **sandboxed `<iframe sandbox>` with a strict CSP**
  served by the backend itself, no Chromium embedded in the app. Works the
  same in any browser; remote content blocked server-side by the CSP and by
  our sanitiser, `cid:` rewritten to local URLs.
- Gives cyletter a second delivery mode: local app (Qt) and a localhost web UI
  from the same widgets.
- Qt backend still needs a view widget: `QtWebEngine` (packaged:
  `python3-qt6-webengine`) with JS off, or fall back to `QTextBrowser`.
- curses backend: html-to-text fallback (`python3-html2text`).
**Status 2026-10-18: implemented** in python-manatools (`YHtmlViewBase` in
`yui_common.py`, sanitiser in `yui_html.py`, backends qt/gtk/curses/web;
web serves it in a sandboxed iframe from `/htmlview`). Verified here:
sanitizer tests 6/6 pass, web headless check "all checks passed"; the qt/gtk/
ncurses demo `test/test_htmlview.py` is interactive and was not run.
Actual API: `setHtml(html, base_policy)`, `setAllowRemote(bool)`,
`remoteContentBlocked()`, `setCidResolver(callable)`, `lastActivatedUrl()`,
link activation reported as `YWidgetEvent` (widget never navigates).
Original proposal text follows for history. Proposed widget: `YHtmlView` (read-only), API: `setHtml(html,
base_policy)`, `setAllowRemote(bool)`, `linkActivated` event (never navigates
itself), `setCidResolver(callable)`. To be specced together with the web
backend work.

### Spike list, revised
- S2 SQLCipher: package exists, verify `python3-sqlcipher3` opens an
  encrypted DB and FTS5 is compiled in.
- S4 Dovecot: sync 100k messages with own IMAP client incl. QRESYNC. Needs a
  Dovecot test instance (author has `~/Workspace/mailserver`).
- S6 (done in manatools; cyletter to re-run with real mail corpus) `YHtmlView` on web + Qt backends with hostile samples
  (script, remote img, CSS exfil, `javascript:` links, giant tables).
- S1/S3/S5 (FreeBSD/Windows/Avalonia): parked.
