# Performance notes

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
