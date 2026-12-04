# Security and performance

One document for both. Part 1 is the security reference: the threat model,
the defences and the tests that pin them, and what is not covered. Keep it
current: when you add a defence, add a test to the matching `test_security_*`
file and a row to the table. Part 2 is the performance reference: how sync was
tuned and measured. Part 3 is the dated security and performance review, kept
as evidence.

## Part 1. Security reference

### Threat model

Untrusted: every byte from IMAP/SMTP servers, every mail (headers, MIME,
HTML, attachments, file names), links, and the network between us and the
server. Trusted: the user, the OS account, the unlocked machine. Out of scope:
malware running as the user while the archive is unlocked, hardware attacks.

### Defences and the tests that pin them

| Area | Defence | Tests |
|---|---|---|
| Transport | TLS verified (chain and host name); plaintext only with explicit opt-in per account; credentials refused over clear text; STARTTLS required when asked for; bytes queued behind the STARTTLS reply are rejected (response-injection) | `test_security_imap`, `test_imap_client`, `test_smtp`, `test_dovecot` |
| IMAP parser | Any malformed reply becomes `ProtocolError`, never another exception; line, literal and per-command size caps; timeouts; mutation fuzzing of the parser and a chaos server | `test_security_imap` (4,000 parser mutations, 150 chaos sessions; both scale with `CYLETTER_FUZZ_ITERATIONS`, `CYLETTER_CHAOS_SESSIONS`) |
| Command injection | Mailbox names and arguments are quoted or sent as literals; CR/LF in names cannot start a command | `test_security_imap::test_mailbox_names_cannot_inject_commands` |
| MIME parsing | Never raises; hostile shapes (30,000-deep nesting, 20,000 parts, 3 MB header lines, 100,000-address headers, encoded-word bombs, 1 MB of unclosed tags) finish in seconds: tag stripping for the index and the plain-text view is linear; indexed text capped | `test_security_mime` |
| Header injection (outgoing) | Control characters and every Unicode line separator rejected in all header values and addresses; Bcc never in headers; 7-bit safe wire format; a reply to the mailing list takes one plain address from the first `mailto:` of `List-Post` and never its query (no recipients, subject or text from the header) | `test_security_mime`, `test_compose` |
| HTML mail | Sanitizer (manatools `YHtmlView`) checked against 73 XSS/tracking/spoofing vectors by an independent checker; remote content blocked by default | `test_security_html` |
| Links | Never opened by the view; confirmation shows the cleaned target, flags user-info tricks, look-alike (IDN) hosts, bare IPs, hidden characters; only http/https/mailto open; a link whose host part a browser would read differently (a backslash, `%`-escapes or other characters no host name has) is not opened | `test_security_text` |
| Terminal output | Escape sequences, control codes and bidi overrides stripped from everything the CLI prints (subjects, bodies, names, server errors) | `test_cli`, `test_security_text` |
| GUI labels | Untrusted text never goes into toolkit labels as-is (Qt guesses rich text from `<`); mail headers are shown inside a sanitising view of their own, a separate document from the mail body, so the mail's CSS cannot hide or cover them (`test_viewmodel::test_mail_css_cannot_reach_the_header_block`, `gui_web_smoke`); server folder names in the message context menu also get `&` doubled, so they cannot set a mnemonic (`menu_label`) | `test_viewmodel`, `test_security_text`, `safe_label` |
| Attachments | Names reduced to a bare file name; save refuses symlinks, private mode; open uses a private temp dir removed on exit; executable-type files, including double extensions, need confirmation | `test_attachments` |
| Storage | SQLCipher (AES-256) with Argon2id-derived key; file private (0600) from its first byte including `-wal`/`-shm`; all SQL parameterised (static check); search input bounded and escaped | `test_store`, `test_security_text` |
| Local archives | Names of local archives and their folders limited to letters, digits, spaces and `- _ .` (no separators, controls or bidi); export only as an encrypted archive under its own passphrase (12+ characters, 5+ different, not the archive name), asked twice, never stored or logged; an existing file is never replaced, a failed export leaves none; copying server mail in queues nothing; an imported file is foreign input: names checked the same way, duplicate names and trees deeper than 16 refused, flags filtered, all or nothing; moving server mail in needs an explicit confirmation flag and is one transaction (local copy plus queued server delete); delete only ever touches local archives, after showing the counts (CLI: `--yes`); an attached file is opened `mode=ro` + `query_only`, never upgraded, its names shown through `safe_label`, and exports leave no side files when opened that way | `test_local`, `test_gui_web` |
| Secrets | Passwords in the OS keyring, never in config or output; failed logins do not echo them | `test_cli`, `test_security_imap` |
| Log: secrets | Every secret `App` reads, stores or is handed (passphrase, passwords, OAuth tokens, client secret) is registered and replaced by `***` in messages and tracebacks; patterns catch what servers or libraries echo (`LOGIN`, `AUTHENTICATE`, SMTP `AUTH`, `Bearer`, token and secret fields, `code=`, `Authorization:`); the protocol trace masks credentials at the source, shows literals and message data as their size and drops mail addresses; subjects, addresses and bodies are never logged | `test_security_log` (full password + OAuth session at DEBUG with the trace on), `test_logging` |
| Log injection | One formatter for every record: CR/LF shown as `\r`/`\n`, other controls and bidi overrides stripped; tracebacks are indented continuation lines, so server text cannot forge a record or carry terminal escapes into `less`/`tail` | `test_logging`, `test_security_log` |
| Log files | Directory 0700, `cyletter.log*` and `crash.log` 0600 whatever the umask (looser existing files are tightened); an unwritable directory falls back to stderr; a failing handler never breaks mail handling | `test_logging` |

### OAuth2 (Gmail, Microsoft 365, custom)

Authorization code flow with PKCE (S256) and a loopback redirect, then XOAUTH2 or
OAUTHBEARER. Code in `cyletter/core/oauth`.

| Risk | Defence |
|---|---|
| Forged or replayed redirect | 256-bit `state`, constant-time compare; wrong-state requests ignored while waiting; first valid callback wins |
| Code interception | PKCE S256 verifier never leaves the process |
| DNS rebinding / other local pages hitting the callback | server binds 127.0.0.1 only, accepts only `/callback` with a matching `Host` header |
| Reflected content in the callback page | static page, no input echoed, CSP `default-src 'none'` |
| Downgrade of endpoints | authorization and token URLs must be https (http only for loopback hosts) |
| Token endpoint tricks | redirects refused, 1 MiB cap, JSON object required, `Bearer` only, server text stripped of control codes |
| Token leakage | tokens only in the OS keyring (`oauth:<account>`), never in config, archive or output; client secret in keyring |
| SASL injection | CR/LF/NUL/0x01 in user or token rejected |
| Cleartext | `security = none` is refused for oauth2 accounts; clients also refuse to send tokens unencrypted |
| Revoked token | one forced refresh and retry; then `ReauthRequired` naming `cyletter account reauth` |

cyletter ships **no client ids**: register your own application (Google Cloud
"Desktop app"; Microsoft Entra public client with redirect `http://localhost`).
Not covered: tested only against fake servers, not live Google or Microsoft;
Gmail X-GM-EXT labels are not used (plain folders); the sign-in runs in the
system browser, whose trustworthiness is out of scope.

### Not covered yet

- Cryptographic review of the archive format and key handling; no key
  stretching tuning for slow machines; passphrase in the keyring is stored in
  clear by the keyring (opt-in `--remember`).
- Encryption of message bodies on the wire beyond TLS (OpenPGP/S-MIME are not
  implemented).
- Fuzzing the real SQLCipher/SQLite layer, the Qt/GTK widgets, and
  `QtWebEngine` itself; the HTML view's engine sandbox is manatools' concern.
- Certificate pinning, DANE.
- Malware scanning of attachments; the executable-type list is a heuristic.
- Denial of service by a legitimate-looking but huge mailbox (memory is bounded
  per message, not per folder listing).

### Hostile-input pass, 2026-10-18 (all fixed unless noted)

- A message nested about 1,000 levels deep raised `RecursionError` in the sync
  path and would have broken syncing for good. Now degrades to headers only.
- Address-list bombs made displaying one message take over ten seconds.
- A `U+2028` in a subject escaped the header check and raised an unhandled
  error instead of a clean refusal.
- A 100,000-character search string crashed the search ("pattern too complex");
  backslashes were not escaped in LIKE patterns.
- Malformed numbers in server replies (`UID abc`, `UIDVALIDITY x`) raised
  `ValueError` instead of `ProtocolError` (so the CLI would show a traceback).
- STARTTLS response injection was possible; now rejected.
- Terminal escape sequences from mail reached the terminal in the CLI.
- The reading-pane header was a Qt label that could be restyled by a hostile
  `From`; headers now render inside the sanitising view.
- Capabilities were not refreshed after login when the server did not resend
  them (latent).
- **Open, in python-manatools (not changed here):** a CSS comment inside a
  `style` attribute is stripped after the forbidden-pattern check, so
  `exp/**/ression(` comes out as `expression(`. Modern engines ignore it. Fix:
  strip comments at the top of `_css_declarations()`. Tracked by a strict
  `xfail` in `test_security_html.py`.

## Part 2. Performance reference

### Sync tuning, 2026-10-18

Measured 2026-10-18 on the author's machine (20 cores, tmpfs `/tmp`) against a real
Dovecot 2.4.5 on localhost with `tools/bench_sync.py` (random text mail, about
2.5 KB each, no attachments, SQLCipher, FTS unavailable). Localhost removes
network latency: expect a real server to be slower on the first sync.

| 50,000 messages (125 MB) | before tuning | after |
|---|---|---|
| first sync | 11.4 s (20k: 24.2 s) | 11.6 s (20k: 4.4 s) |
| peak memory | 124 MB | 46-60 MB |
| archive size | 192 MB (154% of raw) | 82 MB (66% of raw) |
| resync, nothing changed | 0.6 s | 0.5 s |
| resync, 200 flags + 200 new | 1.0 s | 0.9 s |
| list view (newest 2000) | 0.36 s | 0.23 s |

What changed:
- `parse_info` (list fields per message) used `policy.default`, which took about
  90% of sync time. It now uses the legacy parser; results are cross-checked
  against the old implementation in `tests/test_mimeinfo.py`.
- First sync no longer lists flags for every message and then re-fetches them.
- Message bytes are stored zlib-compressed when that saves at least 10%
  (`message.raw_codec`), lossless; incompressible mail and tiny mail stay raw.

Remaining time is mostly waiting for the server and SQLCipher commits.
Not measured: mailboxes with large attachments, high-latency links, 500k+
messages, the GUI table with thousands of rows, FTS5 (not built into
Mageia's SQLCipher).

### Round trips and the message list, 2026-12-01

Changes after the 2026-12-01 review. Numbers are from a synthetic archive
(95,000 messages in one folder, tmpfs, cheap KDF) and the fake IMAP server
of the tests, not from a real server.

- **No whole-folder UID listing.** `UID SEARCH ALL` answers with one line,
  and the client caps a line at 1 MiB: a folder above about 150,000 messages
  could not sync at all. Sync now lists only from the fetch floor up
  (`UID SEARCH UID floor:*`), takes the first window of a new folder by
  position (`UID SEARCH n:*`), and above `engine.SEARCH_MAX` (50,000)
  messages lists with `UID FETCH (UID)`, one short line per message. Whether
  older mail is left is read from the message count; the part below the floor
  is listed only when the floor is about to be cleared.
- **Fewer commands for an unchanged folder.** `ENABLE` goes out once per
  connection, not once per folder. With QRESYNC the extra `UID FETCH top+1:*`
  is skipped when `UIDNEXT` shows nothing new, so such a folder costs its
  `SELECT` only. A listing path no longer asks for the tail it already has.
- **Flag changes of a folder are one commit**, not one per message.
- **The list query is limited in SQL** (`Archive.newest_messages`):
  36 ms instead of 877 ms for the 2,000 rows shown of 95,000.

- **A user action no longer starts a full sync.** The window runs a quick
  sync (`App.sync(quick=True)`, `cyletter sync --quick`): send what is due,
  push the queue, pull only the folders the queued work touches plus INBOX;
  an account with nothing queued is not contacted. A full sync runs at
  start (new), on File > Sync now and every `sync_every` minutes (default 10).
  Both are preferences (`sync_after_change`: `changed`, `all`, `manual`;
  `sync_every`, 0 for never), in File > Preferences and `cyletter settings`.

- **Message bytes are out of the message row** (archive format 4, see
  `ARCHIVE.md`): marking a 28 MB mail read went from 190 ms to under 1 ms.
- **The window keeps its IMAP connections between syncs.** All its syncs run
  on one event loop (`viewmodel.LoopThread`) with `App.keep_connections`: a
  kept connection is asked `NOOP` before use, one idle for more than 4 minutes
  or one that saw an error is not reused, and when a reused one dies in the
  middle the sync is done again once on a new one. Three syncs in a row are
  one sign-in instead of three. The command line still connects per run.
- **A large message (2 MB and more) is parsed on another thread** behind a
  small waiting popup, and the parsed message is reused for reply, forward
  and edit instead of parsing the same bytes again.

Still open: attachments are all decoded when a message is opened; mail is
downloaded 20 messages per command without pipelining; `local_messages` loads
the whole UID map of a folder on every sync; commit cost on a real disk
(`synchronous=FULL`) is not measured.

## Part 3. Review 2026-10-22

Status 2026-10-22. Review of commit `bcef941` plus the uncommitted delayed-send
work (outbox `send_after`, schema v2 migration, `[preferences]`, `cyletter outbox`,
GUI outbox). It was done from three angles: engineering (test suite and
benchmarks), security (code audit with reproducers) and UI/UX (security
warnings as the user sees them, and perceived speed). This is not an external
audit. Part 1 lists the defences in place and part 2 the sync tuning. Every number and output below was measured or run for this
review. Nothing is estimated.

Machine: Intel i7-1280P (20 threads), 15 GB RAM, tmpfs `/tmp`, Mageia, Python
3.13.15, Dovecot 2.4.5. The installed SQLCipher has no FTS5, so search uses the
LIKE fallback. python-manatools came from `~/Workspace/python-manatools`
@ `9e1635d` (`htmlview`).

### Summary

- The suite is green and complete: **446 passed, 1 xfailed, 0 skipped** in
  41.7 s, with the GUI, the sanitizer and Dovecot all exercised.
- The defences claimed in part 1 are each backed by a named test. 14
  were checked one by one (see "Verified defences").
- The new outbox/delayed-send code has **real correctness/security bugs**:
  a message can be delivered twice (S1, S3), a cancelled message can still go
  out (S4), and a failed migration can brick an archive (S2). All four
  reproduce. Fix them before committing this work.
- The GUI breaks the "untrusted text is always cleaned" rule in the message
  list and the folder tree (U1).
- Performance is good: sync handles 50,000 messages in 12 s within 47 MB, unlock
  takes 57 ms, and opening a message takes about 1 ms. The bottlenecks are UX
  rather than speed: the reader clears after every sync, and mail older than the
  2,000-row cap cannot be reached in the GUI.

### 1. Test evidence

```
PYTHONPATH=~/Workspace/python-manatools python3 -m pytest -q -rsx --durations=25
446 passed, 1 xfailed in 41.70s
XFAIL test_security_html.py::test_vector_is_neutralised[style comment trick]
```

| Module | Tests |
|---|---|
| `test_security_html` | 117 |
| `test_oauth` | 53 |
| `test_security_mime` | 56 |
| `test_security_text` | 31 |
| `test_security_imap` | 22 (4,000 parser mutations, 150 chaos sessions by default) |
| `test_attachments` | 21 |
| `test_store` | 9 |

The slowest tests are Dovecot login rules (6.1 s), MIME "many parts" (3.7 s) and
MIME mutation fuzz (2.2 s). The xfail is the known manatools finding
(`exp/**/ression(`) and is still open.

**Environment note:** during this review the manatools checkout was moved from
`htmlview` to `main` (reflog 2026-10-22 15:43), and `main` has no `YHtmlView`.
The run above came before the move. On `main`, about 120 tests are skipped
silently, so a green run then proves nothing about the GUI or the sanitizer.
Consider making those modules fail loudly, or at least print a banner, when
`YHtmlView` is missing.

### 2. Security findings

Severity is the impact on a single-user desktop client. "Repro" says what was
run. Every one listed here reproduced.

#### Outbox and delayed send (new code)

| # | Sev | Finding |
|---|---|---|
| S1 | Medium | **Fixed 2026-12-01** (a sync takes a lock on `<archive>.lock`, and each row is claimed as `sending` before SMTP; `test_cli::test_one_sync_of_a_profile_at_a_time`, `test_smtp`). **Two senders can deliver the same message twice.** `send_outbox` (`core/smtp/outbox.py`) reads the `queued` rows and sends them without claiming a row first. No lock covers the profile across processes or connections: there is no `flock`, lock file or `BEGIN IMMEDIATE`. The GUI worker opens its own `Archive`, so a GUI auto-sync and an `cyletter sync` from cron can both send one row. |
| S2 | Medium | **Fixed 2026-12-01** (migrations run in one explicit transaction; `test_store::test_failed_migration_leaves_the_archive_as_it_was`). **A failed v1→v2 migration leaves the archive unopenable for good.** `Archive._upgrade` (`core/store/archive.py:145`) relies on `with conn:`, but in Python's legacy transaction mode the `ALTER TABLE` runs in autocommit. A failure after the ALTER and before `PRAGMA user_version` is set leaves a v1 archive that already has the column. Every later open then fails. |
| S3 | Medium | **Fixed 2026-12-01** (`retry` accepts only `failed`; `test_cli::test_compose_send_reply_end_to_end`). **`cyletter outbox retry N` requeues a row in state `sent`.** At `app/cli.py:380` there is no state check (the GUI `outbox_send_now` has one). A row stays `sent` when SMTP accepted the message but the IMAP step after it failed, so a retry delivers it again. This breaks the rule "once SMTP has accepted a message it is never sent again". |
| S4 | Medium | **Fixed 2026-12-01** (cancel and edit are one statement that refuses a `sending` row and say "too late"; a row cancelled during the run is skipped; `test_smtp::test_message_on_the_wire_cannot_be_cancelled`). **"Cancel sending" can lie, and the race breaks sync.** While SMTP is transmitting, the row is still `queued`. `viewmodel.outbox_cancel` (`app/viewmodel.py:181`) only refuses `sent`, so the dialog reports "It will not be sent" and the message goes out anyway. If a second due row is cancelled during that send, `send_outbox` hits `outbox_raw()` on a deleted row, and the resulting `KeyError` aborts the sync for that account and every later one (the status bar shows `sync failed: 2`). The UI/UX reviewer rated this High: the feature exists to make cancelling trustworthy. |
| S5 | Info | **Downgrading cyletter sends held mail at once.** The committed `bcef941` has no newer-format check, so it opens a v2 archive, ignores `send_after` and sends held messages immediately. Only users who downgrade across this change are affected. |
| S6 | Info | **An archive with `user_version` 0 gives a traceback.** `Archive.open` fails with `KeyError: 0` (from `MIGRATIONS[0]`), which the CLI does not catch. `application_id` is never checked on open. |

Repro results:

```
S1  two Archive handles, asyncio.gather(send_outbox x2), sender sleeps 200 ms
    results sent: [1, 1]  SMTP deliveries: ['gui', 'cli']
S2  v1 archive, MIGRATIONS patched with a failing second statement
    user_version after failed upgrade: 1
    outbox columns: [..., 'created', 'send_after']
    reopen with real cyletter: OperationalError duplicate column name: send_after
S3  row left in 'sent' after SMTP accepted it, then `cyletter outbox retry 1`
    #1  sent    already accepted by SMTP  to b@x.org
    #1  queued  already accepted by SMTP  to b@x.org
S4  UI cancels rows 1 and 2 (own connection) while the worker sends row 1
    UI: cancelled [1, 2] -> outbox now []
    send_outbox raised KeyError 2
    messages actually handed to SMTP: 1
```

Checked and found defended in the new code:
- **Delay bounds:** `-1`, `999999999`, `true`, `1.5` and `"yes"` are all refused
  with `ConfigError`, and `604800` (7 days) is accepted. The GUI clamps the delay
  and the CLI applies `check_delay` to `--delay`.
- **A newer archive is refused:** `test_store::test_version_1_archive_is_upgraded_and_newer_refused`.
- **Held rows wait and do not count as attempts:** `test_smtp::test_held_messages_wait_until_due`.
- **New output is cleaned:** CLI outbox lines go through `strip_controls`, and GUI
  outbox rows through `safe_label`.
- **The static SQL check still covers `_upgrade`.** Changing the passphrase under
  WAL works: the old passphrase is refused, the file stays `0600`, and no `-wal`
  is left behind.

#### Untrusted text, input validation, secrets

| # | Sev | Finding |
|---|---|---|
| U1 | Medium | **The message list and folder tree show untrusted text unfiltered.** `MailViewModel.messages()` (`app/viewmodel.py:84-89`) passes `sender` and `subject` straight to the table cells. `folder_tree()` (`:75`) does the same with server folder names. Measured cells: `'Invoice ‮fdp.exe \x1b[2J'`, `'PayPal‮'`, `'Inbox‮redloF (1)'`. The reading pane and the CLI do clean these, so the GUI is inconsistent and bidi spoofing works in the list. |
| U2 | Low | **A compose error goes into a label without `safe_label`.** `gui.py:624` does `error.setText("cannot send: %s" % exc)`. A plain reply copies `Reply-To` without checking it (`core/mime/compose.py:135`), so a hostile mail controls this text. Measured: `cannot send: invalid address in To: '<h1>URGENT</h1>'`, which Qt may render as rich text. |
| U3 | Low | **`AccountConfig.validate` does not check types.** `allow_insecure = "false"` (a TOML string) is truthy, so plaintext is allowed and credentials go in clear (the clients only test `not allow_insecure`). Measured: `loaded: security='none' allow_insecure='false'`. `Preferences.validate` does check types. |
| U4 | Low | **The risky-attachment check looks only at the name, but `xdg-open` picks a handler by content.** `is_risky` passes `invoice` (MZ content, `xdg-mime`: `application/x-msdownload`), `notes` (`#!`, `application/x-shellscript`), `report.pdf​` (`application/x-desktop`), and `.jnlp .flatpakref .pyz .pyw .xlam .dotm .chm .vhd .img .one .url .mht`. `safe_name` keeps ZWSP, NBSP and RLO. The temp files are `0600` and not executable, which limits the damage. |
| U5 | Low | **No minimum passphrase strength.** Only an empty passphrase is refused (`app/cli.py:52`). Argon2id t=3, m=64 MiB, p=4 costs 56–68 ms per guess on this machine, which is fine against a strong passphrase but not a weak one. |
| U6 | Low | **`CYLETTER_PASSPHRASE` is never removed from the environment.** Child processes inherit it: `xdg-open` (`gui.py:238`), `webbrowser.open`, and the viewer opened for hostile attachments. |
| U7 | Info | **`KeyringStore` accepts any keyring backend.** It would accept a plaintext one such as `keyrings.alt` (`app/secrets.py:25-46`). Here the chainer resolves to KWallet/libsecret. |
| U8 | Info | **`config.toml.tmp` is world-readable for a moment.** It is created with the umask (0644) and only then `chmod 0600`'d (`app/config.py:200-201`). Profile directories use the default umask. |
| U9 | Info | **The SMTP STARTTLS injection defence is untested.** The Transport row in part 1 names `test_smtp` for it, but the defence comes from `smtplib.starttls`, which drops buffered bytes, and no SMTP test injects any. Only IMAP has `test_starttls_response_injection_is_rejected`. |

#### Supply chain and docs

| # | Sev | Finding |
|---|---|---|
| D1 | Low | **Dependencies are not pinned or locked.** Every runtime dependency is `"*"` and there is no `poetry.lock`. `nh3` is declared but not imported by cyletter or manatools (the sanitizer is the hand-written `HTMLParser` in `yui_html.py`). `cryptography` is used only by `tests/fakeimap.py`. pyproject requires `python-manatools>=0.99.4`, but 0.99.3 is installed, and the sanitizer that actually runs is the unreleased `htmlview` branch. |
| D2 | Info | **The `*.cyletter-blobs/` directory is documented but not implemented.** `CLAUDE.md` describes it, but no code creates it, so there is nothing to secure yet. Fix the doc, or the code. |

#### Security UX (as the user sees it)

| # | Sev | Finding |
|---|---|---|
| X1 | Medium | **Connection errors are raw or empty, and the wait cannot be cancelled.** A self-signed certificate shows `connection test failed: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1032)` with no hint about `CYLETTER_CAFILE`. A silent server shows `connection test failed: ` with nothing after it, because `str(TimeoutError())` is empty, and `sync failed: ` has the same problem. The connection test runs with `cancellable=False` (`gui.py:311`) under a 60 s timeout. |
| X2 | Medium | **A failed GUI unlock quits silently.** A wrong passphrase raises `CliError` and the app exits with no retry. An empty one exits with no message. Started from the desktop entry, the window just vanishes. SQLCipher also prints three `ERROR CORE sqlcipher_page_cipher: hmac check failed` lines to stderr. |
| X3 | Low | **The link dialog looks the same for clean and suspicious links.** The first button is `&Open` either way (`gui.py:275-284`). `describe_link` raises no warning for `https://paypal.com.account-verify.example/login` or `https://www.paypa1.com/`. When a link is blocked, the status bar drops the reason (`gui.py:278`). |
| X4 | Low | **The OAuth fallback URL is cut off.** The popup shows `safe_label(log[-1], 500)` (`gui.py:453`). A Microsoft sign-in message with a login hint is 516 characters, so the URL the user needs when the browser does not open is truncated, and a label cannot be copied from anyway. |
| X5 | Low | **Attachment handling has gaps.** The risky-file prompt cuts the name at 80 characters (`gui.py:223`), so padding can hide `.exe`. "Save…" gives no warning for a risky file. Two attachments with the same name always resolve to the first one. |
| X6 | Low | **Replying to a subject with control characters fails at Send.** `make_reply` copies the subject unchanged, and Send then fails with `ComposeError: control characters in Subject` over a character the user cannot see. |
| X7 | Info | **Some safety states are barely visible.** Blocked remote content shows only as an enabled "Load remote content" button. `delay_send` is off by default, so an ordinary Send cannot be undone. |

### 3. Verified defences

Each part 1 claim below was matched to a test that exists and passes:
STARTTLS injection (IMAP) `test_starttls_response_injection_is_rejected`;
mailbox injection `test_mailbox_names_cannot_inject_commands`; insecure transport
`test_insecure_requires_opt_in_everywhere`; host name
`test_hostname_mismatch_is_rejected`, `test_smtp_hostname_mismatch_is_rejected`;
command byte cap `test_total_bytes_per_command_capped`; private archive
`test_archive_files_are_private_from_creation`; SQL
`test_search_input_cannot_inject_sql`, `test_no_sql_built_from_variables`;
attachments `test_save_is_private_and_refuses_symlink`,
`test_tempfiles_private_unique_and_cleaned`, `test_is_risky`; terminal
`test_terminal_escape_sequences_never_reach_the_terminal`; reading-pane headers
`test_headers_are_escaped_inside_the_view`; links `test_describe_link`,
`test_hidden_characters_are_removed_from_the_opened_url`; Bcc
`test_build_plain_with_attachment_and_bcc`; compose headers
`test_compose_never_emits_extra_headers`; OAuth forged callbacks, host and path
checks, SASL injection, https-only endpoints, cleartext refusal and hostile
token replies (`test_oauth`).

### 4. Performance evidence

#### Sync against a real Dovecot (`tools/bench_sync.py`)

Plain text messages of about 2.5 KB each with no attachments, over localhost.
The benchmark uses a cheap KDF, so "reopen" here measures no key derivation.

| | 20,000 msgs (50 MB) | 50,000 msgs (125 MB) | 50k on 2026-10-18 |
|---|---|---|---|
| first sync | 4.84 s, 42 MB RSS | 11.95 s, 47 MB RSS | 11.6 s, 46-60 MB |
| archive size | 32 MB (64.5% of raw) | 82 MB (65.8%) | 82 MB (66%) |
| resync, nothing changed | 0.38 s | 0.48 s | 0.5 s |
| resync, 200 flags + 200 new | 0.73 s | 0.86 s | 0.9 s |
| list view (newest 2,000) | 0.10 s | 0.23 s | 0.23 s |

Nothing has regressed since the 2026-10-18 tuning (part 2). First sync scales linearly at
about 4,200 msg/s, and memory stays flat.

#### Search (LIKE fallback, 50,000 messages)

| Query | Time | Hits |
|---|---|---|
| `compiler` (common) | 0.001 s | 200 (capped at `limit=200`) |
| `zzznomatch` (full scan) | 0.154 s | 0 |
| `Bench message 49999` | 0.153 s | 1 |
| `s499@example.org` | 0.159 s | 100 |

The bench reports a common word, which stops at the cap. 0.15 s is the real
worst case. The fallback searches only subject, sender, recipients and the
first 200 characters of the body (`PREVIEW_CHARS`, `core/store/mimeinfo.py:18`),
and the user is not told this.

#### Unlock (real KDF profile)

Argon2id t=3, 64 MiB, p=4: `derive_key` median 56.3 ms, `Archive.open` 57 ms
(wrong passphrase 56 ms). The GUI derives the key again for each sync on the
worker thread (about 56 ms, off the UI thread). This is not a startup problem.

#### View model and GUI (synthetic 20,000-message INBOX, 1/3 HTML, 1/10 with a 50 KB attachment)

| Operation | Time |
|---|---|
| `folder_tree` | 0.5 ms |
| `messages()`, 2,000 rows | 124 ms (`list_messages` 102 ms of that) |
| `open_message` + `body_for_view` | median 0.9 ms, max 5.6 ms |
| action + relist | 123 ms |
| search, no hit / `user7@` | 81 / 86 ms |
| web backend: imports, unlock, `MainWindow()`, first GET | 101, 63, 15, 19 ms |
| web backend: `show_folder` / `show_message` / flag / `poll_sync` | 149 / 1.9 / 147 / 159 ms |

**UI writes during sync:** WAL with separate connections. `open_message(mark_read)`
had a median of 0.8 ms and a max of 5.3 ms while the worker committed
20-message transactions (median 8 ms each). There were no "database is
locked" errors.

#### Performance and responsiveness findings

| # | Sev | Finding |
|---|---|---|
| P1 | Medium | **The reading pane clears after every sync.** `poll_sync` calls `show_folder(self.current_folder)` without `keep_message` (`gui.py:753-754`), so `clear_reader()` runs. Every flag or read action asks for a sync, which means the selection, the open message and the remote-content allowance disappear a few seconds after the user acts. |
| P2 | Medium | **Mail older than the newest 2,000 cannot be reached in the GUI.** The list is capped at `LIST_LIMIT=2000`, and the GUI has no search or paging. The status text is also wrong: `"%d message(s) (latest %d shown)" % (len(rows), len(rows))` (`gui.py:163`) prints "2000 message(s) (latest 2000 shown)". `list_messages` (`core/store/archive.py:307`) fetches every row to keep 2,000, which is 80% of the 124 ms. Use `ORDER BY date DESC LIMIT`. **The query is limited in SQL since 2026-12-01; reach beyond 2,000 and the status text are still open.** |
| P3 | Low | **Timers stall behind modal dialogs.** The main loop polls every 500 ms (`gui.py:837`). While compose, the link prompt or the outbox is open, neither `poll_sync` nor the held-send timer runs, so "Send now" in the outbox does nothing until the dialog closes. Sync shows no progress beyond "syncing...". |

Not measured: Qt/GTK rendering of 2,000 rows (Qt was blocked by the manatools
branch change), browser-side rendering for the web backend, high-latency links,
large attachments over IMAP, 500k+ message folders, and FTS5.

### 5. Recommended order of fixes

1. **Outbox (S1, S3, S4):** add a `sending` state, claimed by
   `UPDATE outbox SET state='sending' WHERE id=? AND state='queued'` with
   `rowcount == 1` before SMTP. Cancel refuses `sending` and says "already being
   sent". `send_outbox` treats a missing row as cancelled. `retry` accepts only
   `failed`. Take a profile lock (`flock`) for the duration of a sync. Add the
   four repros above as tests in `test_smtp`.
2. **Migration (S2, S6):** run the upgrade in an explicit
   `BEGIN IMMEDIATE ... COMMIT` (DDL is transactional in SQLite), check
   `application_id`, and raise `ArchiveError` for a version with no migration
   path. Add a test that fails mid-migration.
3. **Untrusted text (U1, U2):** apply `safe_label` in `messages()`,
   `folder_tree()` and the compose error, and validate `to` on plain replies.
   Add `test_security_text` cases and a row to the defences table in part 1.
4. **Config types (U3):** type-check `AccountConfig` the way `Preferences`
   already does.
5. **GUI flow (P1, X2, X1):** keep the open message across syncs. Retry unlock
   in the GUI with an inline error and set `PRAGMA cipher_log_level = NONE`. Map
   connection errors to plain sentences and make the connection test
   cancellable.
6. **Attachments and links (U4, X3, X5):** strip `Cf`/`Zs` characters in
   `safe_name`, treat unknown or missing extensions as risky or sniff the
   content first, and use a middle ellipsis that keeps the extension. Escalate
   the link dialog when it has warnings ("Open anyway", Cancel as the default).
7. **List reach (P2):** limit in SQL, show the real total, and add paging or
   search to the GUI.
8. **Hardening (U5-U8, D1):** passphrase strength warning, removing
   `CYLETTER_PASSPHRASE` from the environment of child processes, refusing
   plaintext keyring backends, creating the tmp config file `0600`, locking
   dependencies, dropping `nh3`, and pinning manatools to the `htmlview` commit.
9. **Docs:** fix the `CLAUDE.md` blobs line (D2) and the SMTP STARTTLS claim in
   the Transport row of part 1 (U9), or add the missing test.
