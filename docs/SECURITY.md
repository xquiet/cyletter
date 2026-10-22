# Security notes

Status 2026-10-18, after the first hostile-input pass. Not an audit: this lists
what is defended, how it is tested, and what is not covered.

## Threat model

Untrusted: every byte from IMAP/SMTP servers, every mail (headers, MIME,
HTML, attachments, file names), links, and the network between us and the
server. Trusted: the user, the OS account, the unlocked machine. Out of scope:
malware running as the user while the archive is unlocked, hardware attacks.

## Defences and the tests that pin them

| Area | Defence | Tests |
|---|---|---|
| Transport | TLS verified (chain and host name); plaintext only with explicit opt-in per account; credentials refused over clear text; STARTTLS required when asked for; bytes queued behind the STARTTLS reply are rejected (response-injection) | `test_security_imap`, `test_imap_client`, `test_smtp`, `test_dovecot` |
| IMAP parser | Any malformed reply becomes `ProtocolError`, never another exception; line, literal and per-command size caps; timeouts; mutation fuzzing of the parser and a chaos server | `test_security_imap` (4,000 parser mutations, 150 chaos sessions; both scale with `ESPEDY_FUZZ_ITERATIONS`, `ESPEDY_CHAOS_SESSIONS`) |
| Command injection | Mailbox names and arguments are quoted or sent as literals; CR/LF in names cannot start a command | `test_security_imap::test_mailbox_names_cannot_inject_commands` |
| MIME parsing | Never raises; hostile shapes (30,000-deep nesting, 20,000 parts, 3 MB header lines, 100,000-address headers, encoded-word bombs) finish in seconds; indexed text capped | `test_security_mime` |
| Header injection (outgoing) | Control characters and every Unicode line separator rejected in all header values and addresses; Bcc never in headers; 7-bit safe wire format | `test_security_mime`, `test_compose` |
| HTML mail | Sanitizer (manatools `YHtmlView`) checked against 73 XSS/tracking/spoofing vectors by an independent checker; remote content blocked by default | `test_security_html` |
| Links | Never opened by the view; confirmation shows the cleaned target, flags user-info tricks, look-alike (IDN) hosts, bare IPs, hidden characters; only http/https/mailto open | `test_security_text` |
| Terminal output | Escape sequences, control codes and bidi overrides stripped from everything the CLI prints (subjects, bodies, names, server errors) | `test_cli`, `test_security_text` |
| GUI labels | Untrusted text never goes into toolkit labels as-is (Qt guesses rich text from `<`); mail headers are shown inside the sanitising view | `test_viewmodel`, `safe_label` |
| Attachments | Names reduced to a bare file name; save refuses symlinks, private mode; open uses a private temp dir removed on exit; executable-type files, including double extensions, need confirmation | `test_attachments` |
| Storage | SQLCipher (AES-256) with Argon2id-derived key; file private (0600) from its first byte including `-wal`/`-shm`; all SQL parameterised (static check); search input bounded and escaped | `test_store`, `test_security_text` |
| Secrets | Passwords in the OS keyring, never in config or output; failed logins do not echo them | `test_cli`, `test_security_imap` |
| Log: secrets | Every secret `App` reads, stores or is handed (passphrase, passwords, OAuth tokens, client secret) is registered and replaced by `***` in messages and tracebacks; patterns catch what servers or libraries echo (`LOGIN`, `AUTHENTICATE`, SMTP `AUTH`, `Bearer`, token and secret fields, `code=`, `Authorization:`); the protocol trace masks credentials at the source, shows literals and message data as their size and drops mail addresses; subjects, addresses and bodies are never logged | `test_security_log` (full password + OAuth session at DEBUG with the trace on), `test_logging` |
| Log injection | One formatter for every record: CR/LF shown as `\r`/`\n`, other controls and bidi overrides stripped; tracebacks are indented continuation lines, so server text cannot forge a record or carry terminal escapes into `less`/`tail` | `test_logging`, `test_security_log` |
| Log files | Directory 0700, `espedy.log*` and `crash.log` 0600 whatever the umask (looser existing files are tightened); an unwritable directory falls back to stderr; a failing handler never breaks mail handling | `test_logging` |

## Findings of this pass (all fixed unless noted)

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

## Not covered yet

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

## OAuth2 (Gmail, Microsoft 365, custom)

Authorization code flow with PKCE (S256) and a loopback redirect, then XOAUTH2 or
OAUTHBEARER. Code in `espedy/core/oauth`.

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
| Revoked token | one forced refresh and retry; then `ReauthRequired` naming `espedy account reauth` |

espedy ships **no client ids**: register your own application (Google Cloud
"Desktop app"; Microsoft Entra public client with redirect `http://localhost`).
Not covered: tested only against fake servers, not live Google or Microsoft;
Gmail X-GM-EXT labels are not used (plain folders); the sign-in runs in the
system browser, whose trustworthiness is out of scope.
