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
- OAuth2 flows (not implemented), certificate pinning, DANE.
- Malware scanning of attachments; the executable-type list is a heuristic.
- Denial of service by a legitimate-looking but huge mailbox (memory is bounded
  per message, not per folder listing).
