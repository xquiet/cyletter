# cyletter — specification (draft 0.1)

Status: draft, 2026-10-17. Nothing here is final until marked **DECIDED**.

## 1. Vision

A fast, single-window, mailbox-centric mail client in the spirit of Eudora
(1990s): plain, keyboard-friendly, mailbox tree on the left, message list on
top, message body below. Mail only. Configuring an account must take under a
minute and work first time.

## 2. Non-goals

- No groupware suite. No calendar, contacts-sync, tasks, notes, RSS.
  (Reaction to KMail/Kontact: integration complexity made setup brittle.)
- No browser-engine UI, no Electron, no embedded Gecko/Chromium.
  (Reaction to Thunderbird: slow, heavy.)
- No cloud service, no telemetry, no account with us.
- No Exchange/EWS/ActiveSync/Graph in v1. Standard IMAP + SMTP only.

## 3. Functional requirements (v1)

### 3.1 Protocols
- IMAP4rev1 (RFC 3501) and IMAP4rev2 (RFC 9051) where server offers it.
  Extensions: IDLE, CONDSTORE/QRESYNC, NAMESPACE, SPECIAL-USE, MOVE,
  UIDPLUS, LIST-EXTENDED, SORT/THREAD (optional, local fallback).
- SMTP submission (RFC 6409) port 587 STARTTLS, port 465 implicit TLS.
  AUTH: PLAIN, LOGIN, SCRAM-SHA-256, XOAUTH2/OAUTHBEARER.
- TLS only. Plaintext refused by default; explicit per-account override with
  loud warning. Certificate validation on; pinning/exception per account.
- POP3: out of scope v1 (revisit).

**DECIDED (2026-10-17):** v1 targets standard servers first (Postfix + Dovecot
and equivalents). Google and Microsoft are a later *compatibility layer*, not
part of the core protocol code: Gmail needs OAuth2 and offers X-GM-EXT
(labels as folders); Outlook.com/Exchange Online IMAP needs OAuth2 (basic
auth disabled). Keep provider quirks in `core/providers/`, never in `imap/`.

### 3.2 Account setup
- Wizard: address + password, then autoconfig (Mozilla ISPDB-style XML,
  `autoconfig.<domain>`, SRV RFC 6186, MX heuristics), then test, then done.
- Manual form always reachable, never more than one screen.
- OAuth2 for major providers via system browser + loopback redirect.
- Credentials in OS keyring (Secret Service / KWallet / Windows Credential
  Manager / FreeBSD via libsecret). No plaintext fallback by default.

### 3.3 Mail handling
- Multiple accounts, per-account tree. Optional unified inbox later.
- Offline read, queued actions (flag, move, delete, send) synced on reconnect.
- **DECIDED** Partial first download: a folder synced for the first time (or
  again after a UIDVALIDITY change) gets only its newest 25 messages, so the
  list fills in seconds. Later syncs add new mail and never reach below that
  point. Older mail comes 25 at a time on request: the "Load 25 older
  messages" button under the message list, or `cyletter older FOLDER [-n N |
  --all]`. Archives from before this keep mirroring their folders in full.
  Mail is fetched newest first and INBOX is synced before the other
  folders. While a sync runs the GUI redraws the folder shown (at most every
  1.5 s) as batches land, and a first sync opens the inbox as soon as it has
  mail, so the newest messages appear first instead of after the whole run.
- Delayed sending: a sent message can be held for a while (default 60 s) so
  it can still be cancelled. Profile preference `[preferences]` in
  `config.toml`: `delay_send` (hold every new message, off by default) and
  `send_delay` (seconds, 0 to 7 days); each message can override it in the
  compose window or with `--delay`. Held mail stays in the outbox
  (Compose > Outbox, `cyletter outbox`), where it can be released at once or
  dropped. The GUI starts a sync when the hold ends; without the GUI the next
  `cyletter sync` after that sends it. Once SMTP is transmitting a message it
  can no longer be cancelled.
- Compose: plain text first-class, HTML optional. Reply/forward, attachments,
  drafts synced to server Drafts, identities, signatures.
- Threading toggle, sort by any column, quick filter, full-text search
  (local index) plus server SEARCH fallback.
- MIME: RFC 2045-2049, 2231, 6532 (UTF-8 headers), multipart/alternative
  **DECIDED:** message view defaults to HTML (Outlook/eM Client/Eudora
  style); plain-text view one keystroke away; per-sender override. HTML is
  always sanitised, JS disabled, remote content (images, CSS, fonts) blocked
  until the user allows per message/sender, `cid:` resolved locally, links
  show real target before opening, no navigation inside the view.
- Crypto: OpenPGP and S/MIME — v2, not v1.

### 3.4 Eudora-flavoured UX
- Mailbox tree, user-defined folders at any depth, drag and drop.
- Per-message **labels** (colour + name) and **priority** column.
- **Filters** run on arrival, local and editable as simple rule lists.
- **Stationery**/canned replies.
- **Personalities** = identities.
- Fully usable with keyboard only. Dense, low-chrome list view.
- Small, fast startup target: window usable < 1 s on a 100k-message store.
- Help menu: user manual in the HTML view, credits (python-manatools and the
  other libraries), About.

### 3.5 Local archive (the "pst-inspired" part)
See `docs/ARCHIVE.md`. Summary: one user-owned local store format that holds
mail from any account plus local-only folders, portable, inspectable,
exportable, crash-safe. First step done (2026-11-19): named local archives
with nested folders beside the accounts, copy of any message into them, and
export of one to a separate archive file that is always encrypted under its
own passphrase, import of such a file back into a profile, opening one
read-only beside the profile, rename and delete, and moving server mail in
after confirmation (`cyletter local ...`, Local menu, tree context menu).

## 4. Non-functional requirements

- Platforms: **Mageia Linux (10/Cauldron) first, packaged as RPM.** FreeBSD,
  Windows, macOS later and not designed against yet, only not precluded.
- No data loss: every write crash-safe; never delete server mail on a local
  bug path; destructive ops confirm or are undoable.
- Security: **DECIDED: encryption at rest is v1.** The profile archive is
  encrypted (SQLCipher, see ARCHIVE.md). No inline script, remote content
  off, attachment open warns on executables, header/HTML injection tested,
  parsers fuzzed, HTML view in a sandboxed process where the engine allows.
- Accessibility: keyboard nav, screen-reader labels, scalable fonts.
- i18n from day one (gettext or equivalent). English + Italian first.
- Config: single plain file (TOML) + keyring. No database for settings.
- Diagnostics: one rotating text log per profile (0600) recording activity,
  connections, errors and every unhandled exception; never secrets, subjects,
  addresses or message text. Optional redacted protocol trace. See
  `docs/LOGGING.md`.

## 5. Stack

**DECIDED (2026-10-18):** Mageia Linux first. Python 3 + python-manatools
(author implements missing manatools components, including the in-progress
web backend). Core stays a pure library (`cyletter.core`, no GUI imports).
FreeBSD and Windows are deferred, not dropped; the core/GUI split keeps them
open. Background and rejected options: `docs/STACK-EVALUATION.md`.
The table below is the first-pass comparison, kept for history.

| Option | Linux | FreeBSD | Windows | Notes |
|---|---|---|---|---|
| Python + python-manatools (Qt/GTK/curses/web backends) | yes | yes | Qt backend | User fluent; already multi-backend; curses gives free TUI; FreeBSD gets Qt/GTK from ports. Perf risk on huge stores, mitigated by SQLite-backed store. |
| C# .NET 10 + Avalonia | yes | **unconfirmed**: not in documented platform list, forum reports of failures | yes | Best-looking cross-platform .NET UI; FreeBSD is the blocker. |
| C# .NET 10 + Eto/GtkSharp | yes | possible | partial | FreeBSD via GTK, weaker on Windows. |

**Recommendation:** Python + python-manatools, with protocol/store core
written as a GUI-independent package (`cyletter.core`) so a different frontend,
or a core rewrite in another language, stays possible.

Library candidates (Python), all to be vetted for licence, maintenance and
IMAP-extension coverage before adoption: `aioimaplib`/`imapclient`,
`aiosmtplib`, stdlib `email` (policy=default), `keyring`, `tomllib`,
`sqlite3` + FTS5. Own IMAP layer is a real possibility (QRESYNC support in
existing libs is weak).

## 6. Architecture sketch

```
 frontends (manatools: qt | gtk | curses)
        |  events / view-models
 cyletter.app     controller, commands, undo, settings
        |
 cyletter.core
   imap      async client, sync engine (UID/MODSEQ state machine)
   smtp      submission, outbox queue
   mime      parse/build/sanitise
   store     local archive (see ARCHIVE.md) + search index
   filters   rule engine
   autoconf  account discovery
   secrets   keyring wrapper
```

Rule: `core` never imports a GUI toolkit. All I/O async, UI thread never blocks.

## 7. Name and licence

- Name **cyletter**: web searches (2026-10-17) found no software, company,
  project or trademark using "cyletter". Near names: ESPEED (eSpeed/Tradeweb
  financial trading trademark; different field and spelling), ESPED (German
  paediatric epidemiology project), EspoCRM, Esper.io. Not a legal clearance.
  TODO before public release: check USPTO/EUIPO/WIPO brand databases,
  GitHub/GitLab/PyPI/Flathub names, domains (cyletter.org/.com/.net),
  Mageia/Debian/FreeBSD package names.
- Licence: **DECIDED (2026-10-18): GPL-3.0-or-later.** `LICENSE` holds the
  GPLv3 text. Compatibility checked: python-manatools is LGPL-2.1-or-later
  (LICENSE file, `pyproject.toml`, all source headers "LGPLv2+"); the "or
  later" lets cyletter use it under LGPLv3 terms, which GPLv3 permits. Other
  deps: PySide6/Qt (LGPLv3), SQLCipher (BSD-style, attribution required),
  nh3/cryptography/argon2-cffi/keyring (MIT/BSD/Apache-2.0, all GPLv3
  compatible). Rule: any new dependency must be GPLv3-compatible (no
  GPLv2-only, no SSPL/BUSL, no proprietary). New source files carry an SPDX
  header `SPDX-License-Identifier: GPL-3.0-or-later`. Contributions inbound =
  outbound (no CLA for now).

## 8. Milestones

1. M0 — repo, spec, archive format spec, licence decision.
2. M1 — `core.store` prototype + CLI to import an mbox and list/search.
3. M2 — IMAP read-only sync into store; curses frontend list view.
4. M3 — SMTP send, outbox, compose; Qt frontend.
5. M4 — filters, labels, autoconfig wizard, OAuth2.
6. M5 — packaging (Mageia RPM, FreeBSD port, Windows installer), beta.

## 9. Open questions

1. Stack: confirm Python + manatools?
2. (resolved) Licence GPL-3.0-or-later.
3. Archive format: see ARCHIVE.md section 6.
4. Own IMAP implementation vs wrapping a library?
5. HTML mail rendering widget on Qt/GTK/curses: which engine, if any?
6. Windows priority: first-class from M3, or later?
7. User manual: shipped in the package (current) or fetched from a website?
