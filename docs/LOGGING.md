# Logging

Status: implemented (work items 1 to 7 of §8). §10 records where the code
differs from this plan or decides something the plan left open.

Before this work cyletter had no logging at all: the CLI
prints through `App.out`, the GUI keeps the last sync's `App.out` lines in
memory (File > Sync report), and errors end up only in the status line or on
stderr. A crash in a worker thread or an unexpected exception in the GUI event
loop leaves no trace.

Goal: one text log per profile that records activity, connections, errors and
every unhandled exception, without ever holding a secret and without letting
hostile server or mail text forge or corrupt log lines.

## 1. Rules

- `cyletter.core` only calls `logging.getLogger(__name__)`. It never adds
  handlers, never calls `basicConfig`, never sets levels. Only `cyletter.app`
  configures logging (same split as the GUI rule; `test_layout` checks it).
- Never logged, at any level: passwords, the archive passphrase, OAuth access
  or refresh tokens, client secrets, authorization codes, SASL payloads,
  message bodies, raw messages, attachment contents.
- Not logged by default (INFO): subjects, addresses, message previews. This
  is metadata about the mail itself, and the log is plain text next to an
  encrypted archive. Counts, UIDs, folder names, hosts and sizes are fine.
- Every message goes through one formatter that escapes CR, LF and other
  control characters (`strip_controls`, plus `\n` turned into `\\n`), so a
  folder name or server reply cannot start a fake log line or carry terminal
  escapes into `less`/`tail`.
- Logging must never break mail handling: handler errors are swallowed
  (`logging.raiseExceptions = False`), and a log directory we cannot write
  falls back to stderr with one warning.

## 2. Where and how

- Path: `$CYLETTER_HOME/logs/cyletter.log` when `CYLETTER_HOME` is set, otherwise
  `$XDG_STATE_HOME/cyletter/cyletter.log` (default `~/.local/state/cyletter/`).
  Add `Paths.log_dir`, so tests and the demo profile get their own logs.
- Directory 0700, file 0600, created with `os.open(..., 0o600)` so the umask
  does not matter. Same check as `config.toml`.
- `RotatingFileHandler`, 1 MB x 5 files. Size is configurable, not the format.
- Format: `2026-10-22T16:45:01.123+02:00 INFO  cyletter.core.sync.engine [sync-1] message`
  (ISO time with offset, level, logger, thread name, message). One line per
  record; tracebacks are indented continuation lines that the formatter
  builds itself, so they cannot be confused with a new record.
- One process writes at a time in practice. CLI and GUI running together on
  one profile can both append; rotation races are acceptable (documented).
- Opt-in console mirror: `-v/--verbose` on the CLI logs to stderr too.
- Nothing else reaches stderr: `setup_logging` gives the Python root logger a
  `NullHandler`, so a library calling `logging.basicConfig()` (dbus-python does,
  on a KWallet introspection error) cannot mirror the log onto the terminal,
  where it would be drawn across the ncurses screen.

## 3. Levels and switches

| Switch | Effect |
|---|---|
| default | INFO to the file |
| `--log-level LEVEL` (CLI), `CYLETTER_LOG_LEVEL` | DEBUG, INFO, WARNING, ERROR |
| `[preferences] log_level` in `config.toml` | same, persistent; add to `Preferences` (unknown keys are rejected, so this needs the dataclass field) |
| `CYLETTER_IMAP_TRACE=1` | protocol trace on logger `cyletter.wire` at DEBUG: every IMAP/SMTP line sent and received, redacted (§5), literals replaced by `{N bytes}`. Off by default, never on through the GUI without a warning dialog |
| `CYLETTER_LOG_FILE` | override the path (tests, debugging) |

Priority: command line, then environment, then `config.toml`, then default.

## 4. What to log

| Area | Records (INFO unless noted) |
|---|---|
| Startup | cyletter version, Python, platform, front end (cli/gui), `MUI_BACKEND`, manatools path and whether it has `YHtmlView`, FTS5 present or not |
| Archive | open (path, format version), migration v→v+1, wrong passphrase (WARNING, no attempt text), KDF profile id, passphrase change, reindex |
| Keyring | backend chosen, backends skipped and why (`KeyringStore`, WARNING) |
| Config | file loaded, accounts count, `ConfigError` (ERROR) |
| IMAP connection | host:port, security mode, TLS version and cipher, certificate subject/issuer and expiry, verification failure (ERROR with the reason), STARTTLS outcome, greeting, capabilities (DEBUG), ENABLE result, login mechanism and outcome (never the user's password; user name is OK), timeouts, disconnects, `ProtocolError` (ERROR, with the offending line truncated to 200 chars and escaped) |
| Sync | per account: start, push result (done, dropped with reason), Sent copies; per folder: path taken (QRESYNC / CONDSTORE / full), added/removed/flag changes, UIDVALIDITY reset (WARNING), fetch floor moves, duration; whole run duration |
| Older mail | folder, how many requested, downloaded, new floor |
| Outbox / SMTP | outbox id, recipient count, size, held until, accepted (queue id from the server reply if any), temporary failure (WARNING, deferred), permanent failure (ERROR, server reply escaped), Sent copy appended or lost |
| OAuth | provider, browser flow started/finished/cancelled, token refresh ok/failed (never the tokens or the code), loopback port |
| Account wizard | autodetection sources tried and result, connection test outcome |
| GUI | window opened/closed, user actions by message id (read, flag, move, delete), sync requested/started/finished, link blocked by `describe_link` (WARNING, scheme only), attachment saved/opened (path, not content) |
| Exceptions | everything in §6 |

DEBUG adds: per-batch fetch timing, SQL migration statements, flag diffs by
UID, render warnings from `render_message` (it never raises, but it does
swallow exceptions in `mimeinfo.py`/`render.py`: log those at DEBUG with the
exception type, so bad mail can be diagnosed without the content).

## 5. Redaction

Two layers, both in `app/logsetup.py`, applied as a `logging.Filter` on every
handler:

1. Known secrets: `register_secret(value)` adds a value the process holds
   (archive passphrase, IMAP/SMTP passwords read from the keyring or prompt,
   access and refresh tokens, client secrets). The filter replaces any
   occurrence in the formatted message and in exception text with `***`.
   `App` registers them where it obtains them (`passphrase()`, `_login`,
   `token_manager`, `_sender`).
2. Patterns, for what a server or library might echo back: IMAP
   `LOGIN <user> <password>`, `AUTHENTICATE <mech> <payload>` and SASL
   continuation lines, SMTP `AUTH PLAIN/LOGIN/XOAUTH2 ...`, `Bearer ...`,
   `access_token=`, `refresh_token=`, `client_secret=`, `code=` in a
   redirect URL, `Authorization:` headers.

The wire trace (§3) also redacts at the source: `ImapClient.command` marks
LOGIN/AUTHENTICATE lines as sensitive and logs only the verb, the same in the
SMTP client. Redaction at the source is the main defence; the filter is the
safety net.

## 6. Unhandled exceptions

| Where | Today | Plan |
|---|---|---|
| CLI `main` | catches a list of known errors, prints one line; anything else is a raw traceback on stderr | known errors: log at ERROR (no traceback) and print as now. Anything else: log with traceback, print `cyletter: internal error, see <log path>`, exit 2 |
| Main thread, any front end | nothing | `sys.excepthook` logs CRITICAL with traceback, then calls the previous hook |
| Worker threads (`SyncRunner`, `_run_blocking`, OAuth loopback server) | caught and shown in the status line / popup | keep that, add `log.exception(...)` in those `except` blocks; `threading.excepthook` for any thread that does not catch |
| asyncio | `asyncio.run` in `App` callers; "Task exception was never retrieved" goes to stderr | one helper `run_async(coro)` in `app` that installs a loop exception handler logging to `cyletter.asyncio`; use it everywhere `asyncio.run` is called today (cli.py, gui.py) |
| GUI event loop (`MainWindow.handle`) | an exception kills the window | wrap each event in try/except: log with traceback, put "internal error, see log" in the status line, keep running. Quit only on repeated failures in a row |
| Hard crashes (Qt/GTK bindings, SQLCipher) | nothing | `faulthandler.enable(file)` writing to `crash.log` next to the log (kept open for the process lifetime) |

Exception messages often carry server text: they pass through the same
escaping formatter, and tracebacks never include local variables.

## 7. GUI integration

- File > Sync report keeps showing the last run, but reads the records of
  that run from an in-memory handler instead of the `App.out` list.
- New File > Open log folder (uses the same safe opener as attachments).
- Status line on failure: "... see File > Sync report" as now; for internal
  errors "see the log".
- `App.out` lines also go to the logger at INFO, so CLI output and the log
  agree. Later the `out=` callback can become a log handler.

## 8. Work items, in order

1. `Paths.log_dir`; `app/logsetup.py` with `setup_logging(paths, level,
   console=False)`, formatter (escaping, ISO time, continuation lines),
   rotating 0600 handler, redaction filter and `register_secret`. Call it
   first thing in `cli.main` and `run_gui`. Tests: file mode, rotation,
   escaping, fallback to stderr when the directory is not writable.
2. Exception plumbing (§6): excepthooks, `run_async`, CLI internal-error
   path, `MainWindow.handle` guard, faulthandler. Tests: an exception raised
   in a thread, in a task, in the CLI and in a GUI event each end up in the
   log with a traceback and the program keeps the documented behaviour.
3. Loggers in `core`: imap client (connect, TLS, login outcome, protocol
   errors), sync engine, push, outbox/SMTP, oauth, store (open, migrate),
   `app/secrets.py`. Extend `test_layout` so `core` never configures logging.
4. Secret registration in `App`; pattern redaction; wire trace with source
   redaction. Tests in `test_security_text` (or a new `test_security_log`):
   run a full fake-server session (password login, OAuth login, sync, send)
   with level DEBUG and trace on, then assert that no password, passphrase,
   token, client secret, body text, subject or address appears anywhere in
   the log files. Hostile folder names / server replies with CR, LF and ANSI
   escapes must come out as one escaped line.
5. Preferences field `log_level`, CLI `--log-level`/`-v`, env variables.
6. GUI: Sync report from the in-memory handler, Open log folder.
7. Docs: rows in the defences table of `docs/SECURITY_AND_PERFORMANCE.md`
   (secret redaction, log injection, file permissions), `SPEC.md`, the env
   variables in `CLAUDE.md`.

Items 1 and 2 are useful on their own and can ship first.

## 9. Decisions and open questions

- **DECIDED**: subjects and addresses are never logged, at any level (the
  login user name, often an address, is the one exception, §4). The log can
  be attached to a bug report as it is; the mail itself is in the encrypted
  archive.
- **DECIDED**: the log stays plain text (0600), not encrypted and not inside
  the archive. With the rules above it holds hosts, folder names, counts and
  ids, and it exists before the archive is open.
- **DECIDED**: retention by size only (1 MB x 5 files).
- **DECIDED**: no journald/syslog handler: one place to look, and the journal
  is readable by others and outlives the profile.
- Open: one log per profile (built) or per account? Records name the account
  by id, which is enough so far.
- Open: Windows/FreeBSD paths when those ports arrive
  (`%LOCALAPPDATA%\cyletter\logs`).

## 10. Implementation notes

Code: `app/logsetup.py` (setup, formatter, redaction, hooks, capture),
`core/wire.py` (protocol trace), `app/secrets.py` (`RedactingStore`), loggers
in `core` and `app`. Tests: `tests/test_logging.py`, `tests/test_security_log.py`.

- Setup: `cli.main` configures logging before anything else; `run_gui` is only
  reached through it and does not repeat the call. A `Paths` built without
  `log_dir` logs to `logs/` next to its `config.toml`.
- Levels: the loggers stay at INFO or below and each handler filters to the
  chosen level, so File > Sync report can capture INFO records while the file
  records only warnings. `-v` and `--log-level` go before the command
  (`cyletter -v sync`); `cyletter settings --log-level LEVEL` and Preferences store
  the level (the GUI applies it at once). `log_level` in `config.toml` must be
  upper case; the command line and `CYLETTER_LOG_LEVEL` accept any case; a bad
  `CYLETTER_LOG_LEVEL` is ignored with a warning in the log.
- `CYLETTER_LOG_FILE`: the crash log becomes `<file>.crash`; a missing parent is
  created 0700, an existing one keeps its mode.
- Redaction: `App` wraps its secret store in `RedactingStore`, so every value
  read or stored (both tokens of an OAuth token set) is registered; the
  passphrase, the wizard's password and fresh sign-in tokens are registered
  where they appear. Values shorter than 4 characters are not registered
  (they would blank out ordinary words); redaction at the source covers them.
  The verb patterns (`LOGIN`, `AUTHENTICATE`, `AUTH`) match in upper case
  only, and `AUTH` skips EHLO mechanism lists, so ordinary log text is left
  alone.
- Addresses: the trace replaces every mail address with `(address)`; server
  errors that may echo one (SMTP refusals, dropped changes, protocol errors)
  pass through `textsafe.mask_addresses`. User names are logged (§4), and
  are often addresses.
- `App.out` lines are *not* sent to the log (§7 suggested it): `show`, `list`,
  the sign-in URL and refused-recipient warnings carry bodies, subjects or
  addresses. The Sync report shows the run's log records instead, and the
  status line counts WARNING and worse as problems.
- Exceptions: the crash log is skipped when faulthandler is already on
  (`python -X faulthandler`, pytest). The GUI event guard is
  `viewmodel.EventGuard`; it closes the window after 5 failures in a row.
- Trace: the GUI asks Continue/Quit when it starts with the trace on.
- Not logged: SMTP queue ids (smtplib's `sendmail` drops the final reply).
  A protocol error keeps at most 200 characters of the last server line.
