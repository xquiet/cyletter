# cyletter local archive — design notes (draft 0.1)

Status: discussion draft. Nothing decided.

## 1. Why a custom archive

Goal: one user-owned file (or small set) holding mail from any account plus
local-only folders, like Outlook's PST: easy to back up, move, open on another
machine, keep forever, and independent from any server.

What PST got right: single container, folder tree, offline search, attachments
inside, portable.
What PST got wrong: opaque and proprietary, corruption-prone, 2 GB limit in
old ANSI format, needs repair tool, unreadable without Outlook.

cyletter archive must keep the first list and fix the second.

## 2. Requirements

1. **Crash-safe**: power loss mid-write never corrupts older data.
2. **Open and documented**: spec published, readable by simple tools.
3. **Lossless**: original RFC 5322 bytes of every message kept verbatim.
   Parsed headers/index are derived data, rebuildable.
4. **Fast**: list 100k messages sorted/filtered in well under a second; open
   archive without full scan.
5. **Searchable**: full-text index, rebuildable.
6. **Portable**: byte-order and path independent; same file on Linux,
   FreeBSD, Windows.
7. **Exportable**: to mbox, Maildir, .eml tree, and importable from the same
   (and PST via external tool, later).
8. **Large**: tens of GB, millions of messages, no 2/4 GB limits.
9. **Mergeable/syncable**: IMAP state (UIDVALIDITY, UID, MODSEQ) stored per
   folder so server sync resumes after restart.
10. **Multi-process safe enough**: single writer, readers allowed; second
    cyletter instance detects lock, no corruption.
11. **Optional encryption at rest** (v2).
12. **Versioned**: format version + forward-compat rules + migration path.

## 3. Candidate designs

### A. SQLite database as container ("application file format")
One `.cyletter` file = SQLite DB. Tables: accounts, folders, messages
(raw blob + parsed columns), attachments (dedup by hash), labels, threads,
FTS5 virtual table, sync_state.
- + Crash-safe (WAL/journal), atomic transactions, huge tooling, readable by
  `sqlite3`, FTS5 built in, stable on-disk format documented by SQLite
  project, long-term support commitment to 2050.
- + Fast indexed list queries, trivial schema migration.
- + Single file, cross-platform, exact PST analogue.
- - Large blobs inside a DB: file grows, VACUUM costly; incremental blob I/O
  is OK but not ideal over ~100 MB per attachment.
- - Single file means whole-file backup tools see one big changing file.
- Mitigation: store big attachments (> threshold) as external content-addressed
  files in a sibling `blobs/` dir referenced by hash; archive = DB + blobs dir
  (or a zip/tar "bundle" form for transport).

### B. Maildir/mbox + sidecar index
Mail stays as files; SQLite index beside it.
- + Maximum openness, trivial rsync/backup, no corruption of mail.
- - Not a single container; many small files (slow on some FS, Windows AV);
  index and files can drift; labels/flags encoded in filenames; no PST feel.

### C. Own binary container (page-based, B-tree/log-structured, like NDB layer
of PST)
- + Total control, could be elegant.
- - Re-implements a database: crash safety, indexing, FTS, migrations, tools,
  fuzzing. Large risk and time sink for a mail client. Corruption bugs
  become our reputation.

### D. Append-only log + index (Git/LMDB-ish)
Immutable blobs appended to pack files, mutable metadata in small index DB.
- + Crash-safe by construction for blobs, easy dedupe, good for backup
  (append-only).
- - Compaction/GC complexity; two components again.

## 4. Recommendation (to be debated)

**A with spill-over of big blobs** (hybrid A+D-lite):

```
mail.cyletter              SQLite DB (WAL), schema versioned via user_version
mail.cyletter-blobs/       content-addressed files for objects > N MB (optional)
```

- `PRAGMA application_id` set to an cyletter magic, so `file(1)` recognises it.
- Raw message stored as zstd-compressed blob (or plain, per setting) plus
  parsed header columns for list view.
- FTS5 index in same DB, marked derived: `cyletter reindex` rebuilds.
- Export bundle: `.cyletter` + blobs packed in one tar/zip for moving.
- Format spec lives in `docs/FORMAT.md`; tests include corruption/fuzz and
  crash-injection runs.
- Why not C: SQLite already solved the hard part; our value is mail UX, not
  storage engines. The "PST-inspired" feel (single portable file, folder tree,
  everything inside) is kept, the PST failure modes are not.

## 4b. Decisions (2026-10-17)

- **DECIDED:** SQLite is the container.
- **DECIDED:** one standard *profile archive* per profile (cache + local
  folders), plus **user-created archives** in the identical format. The user
  can create an empty archive, or export a folder/selection/search result to
  a new archive, with its own name and passphrase; archives can be attached
  read-only, opened standalone, imported (merged) into the profile, and
  exported to mbox/Maildir/eml. One format, one code path: the profile
  archive is just the default instance.
- **DECIDED:** encryption at rest in v1 (below).

### Encryption design (draft)

- Engine: **SQLCipher** (Community Edition, BSD-style licence; requires
  attribution in app/docs). Whole-file page encryption (AES-256), so message
  bodies, headers, labels *and the FTS index* are all ciphertext. Plain SQLite
  with app-level blob encryption is rejected: it leaks metadata and the
  search index.
- Key: random 256-bit master key per archive, wrapped by a key-encryption key
  derived from the passphrase with Argon2id (params stored in header). Profile
  archive may additionally store the wrapped key in the OS keyring for
  unlock-at-login; user-created archives always ask for their passphrase
  unless the user opts in. Changing passphrase re-wraps, no re-encrypt.
- Header (unencrypted, minimal): magic, format version, KDF id and params,
  salt, wrapped-key blob. Nothing about content.
- Crypto agility: version + cipher id fields; migration tool to re-key.
- Memory: keys held in locked memory where the OS allows, zeroed on lock;
  auto-lock after idle; no plaintext temp files (attachments opened via
  in-memory or per-session encrypted temp dir wiped on exit).
- Threat model to write: stolen laptop/backup (covered); malware running as
  the user while unlocked (not covered); attacker with disk image + weak
  passphrase (Argon2id cost mitigates, passphrase strength meter).
- Availability: `sqlcipher3-binary`-style wheels exist for Windows/Linux;
  FreeBSD needs build from ports/source (**unverified**, spike S2 in
  STACK-EVALUATION.md). Fallback if packaging fails: bundle our own
  SQLCipher build.

### Implemented key handling (2026-10-18, deviates from draft above)

First code (`cyletter/core/store`) uses a **single file, no header/sidecar**:
SQLCipher random salt (first 16 bytes of the file) + Argon2id(passphrase,
salt) = raw 256-bit SQLCipher key. KDF parameters are versioned profiles in
code (`kdf.KDF_PROFILES`, append-only; open tries each). Passphrase change is
`PRAGMA rekey` (full re-encrypt, new salt), not a re-wrap of a master key.
Reason: keeps the PST-like single portable file. Cost: changing passphrase on a
huge archive is slow. Revisit if that hurts (wrapped master key needs a
plaintext header, which SQLCipher can provide via `cipher_plaintext_header_size`).

Messages are stored zlib-compressed per message (`message_raw.codec`) when that saves at
least 10%; the raw bytes returned by `raw_message` are always identical to what
the server sent.

Schema versions: `PRAGMA user_version` (mirrored in `meta.format_version`).
`Archive.open` upgrades an older file in place, one step at a time from
`schema.MIGRATIONS`, inside one transaction, and refuses a file newer than the
running cyletter. Version 2 (2026-10-19) adds `outbox.send_after`, the time a
held ("send later") message may go out; version 1 rows get 0, due at once.
Version 3 (2026-10-22) adds `folder.fetch_floor`: a folder filled from empty
gets only its newest 25 messages, and this is the lowest UID downloaded;
sync never fetches below it, "load older" lowers it. NULL means nothing
older was left on the server, which is what version 2 folders get (they were
mirrored in full).
Version 4 (2026-12-01) moves the message bytes from `message.raw` /
`message.raw_codec` to their own table `message_raw(message_id, codec, raw)`,
deleted with its message by the foreign key. A change of flags or folder
rewrites the message row, and with the bytes in it that rewrote the whole
mail (190 ms for a 28 MB message, now under 1 ms). The migration copies the
bytes and drops the two columns in one explicit transaction (`BEGIN
IMMEDIATE` ... `COMMIT`): a step that fails rolls everything back and the file
stays at its old version. It took 3.2 s for 101,000 small messages; the file
grows until its free pages are used again (232 MB to 360 MB in that run), and
it needs about that much free disk space while it runs.

Version 5 (2026-12-01) adds the outbox state `sending`: a sender claims a
due row (`queued` to `sending`, one `UPDATE` that also checks `send_after`)
before SMTP sees the message, so a cancel or an edit from another connection
cannot be told "not sent" about a message that is on the wire, and two
senders cannot take the same row. A row found in `sending` when a send run
starts was left by a run that died; whether the server took it is unknown,
so it becomes `failed` with a text that says so and is neither sent again
nor dropped. The state is a `CHECK` on the column, so the (small) outbox
table is made again by the migration.

A read-only open upgrades nothing. It accepts the formats in
`schema.READABLE_VERSIONS` (3, 4 and 5), so archive files exported before
version 4 still open, and reads the bytes from where that format keeps them.

Indexes added later (`schema.LATE_INDEXES`, so far `message(folder_id, flags)`
for the unread counts) are not a new version: a writable open creates the
missing ones, an older cyletter ignores them.

### Local archives (2026-11-19, first step)

Code: `cyletter/core/store/local.py`. A local archive is an `account` row of
kind `local` in the profile archive, built with the same calls as the mirror
of an IMAP account (`add_account`, `add_folder`, `add_message`). It shows in
the folder tree beside the accounts, has nested folders, no sync fields, and
nothing in it is ever queued for a server.

- **Names** of local archives and their folders are *simple*: 1 to 64
  letters, digits, spaces and `- _ .`, starting with a letter or digit, not
  ending with a space or dot (`check_name`, NFC-normalised). Archive names
  are unique among all accounts and folder names among siblings, whatever
  the letter case. Folders nest at most 16 deep.
- **Filling**: any message can be *copied* into a local folder (bytes and
  flags; the server keeps its message). Local mail moves freely between local
  folders and local archives. *Moving* server mail into a local archive
  stores the bytes locally and deletes on the server like a normal delete
  (the account's Trash when it has one, else expunge), queued in the same
  transaction. `actions.move_message` refuses it with `ServerRemovalNeeded`
  unless the caller passes `remove_from_server=True`: the GUI asks first, on
  the command line typing `cyletter move` is the confirmation.
- **Rename and delete** (`local.rename`, `rename_folder`, `delete`,
  `delete_folder`): local archives and their folders only, never an account
  or a mirrored folder. Delete takes the subtree and its mail and cannot be
  undone, so the GUI shows the counts and asks, and the CLI needs `--yes`.
- **Export** (`local.export`): one local archive, folders and mail, goes to a
  new archive file of the identical format (`role = user`, `name` = the
  archive name) that `Archive.open` reads. The file is always encrypted
  under its own passphrase, which is asked twice, never stored, and must have
  at least 12 characters, 5 of them different, and not be the archive name
  (`check_passphrase`). There is no unencrypted export. An existing file is
  never replaced and a failed export leaves no file.

- **Import** (`local.import_file`): the local archives of an exported file
  (opened with its own passphrase) are added to the profile, in one
  transaction. The file is treated as foreign input: archive and folder
  names must pass `check_name`, duplicates and trees deeper than 16 are
  refused, flags are filtered. A name already in use here is refused; the
  archive can come in under another name (`--name`, asked in the GUI).

- **Open read-only** (`local.open_readonly`, `Archive.open(readonly=True)`):
  an archive file is opened with SQLite `mode=ro` plus `query_only`, so no
  call can change it, and one of another format version is refused, not
  upgraded. The GUI shows its accounts in the tree as `name [read-only]`
  until the file is closed or cyletter quits (nothing is remembered, the
  passphrase is asked each time); its mail can be read, quoted in a reply
  and copied into a local archive, nothing else. In the view model its
  folder and message ids are shifted by `slot * SLOT`. Names from the file
  go through `safe_label`. `cyletter local inspect FILE` is the CLI form.
  Exports leave WAL mode (`make_portable`), so a read-only open creates no
  `-wal`/`-shm` files beside them; other archives (a profile) do get them.

Not done yet: export of a folder or a selection, search inside an attached
file, drag and drop, mbox/Maildir/eml (if added, it needs its own decision: those
formats are plain text).

**Finding:** Mageia's `sqlcipher`/`python3-sqlcipher3` is built **without
FTS3/FTS4/FTS5** (`no such module: fts5`). The store detects this and falls
back to LIKE over subject/sender/recipients/preview. Full-text body search
needs the Mageia package rebuilt with `-DSQLITE_ENABLE_FTS5`.

## 5. Sketch of logical model

```
account(id, name, kind[imap|local], settings_ref)
folder(id, account_id, parent_id, name, special_use, uidvalidity,
       highestmodseq, fetch_floor, sync_state)
message(id, folder_id, uid, rfc822_hash, size, date, subject, from, to,
        msgid, in_reply_to, thread_id, flags, label_id, priority,
        preview, has_attach, raw_blob | blob_ref)
attachment(id, message_id, name, mime, size, hash, blob | blob_ref)
label(id, name, colour)
filter(id, account_id, order, rule_json)
fts(message_id, subject, body, from, to)   -- FTS5, derived
pending_op(id, account_id, kind, payload, created)   -- offline queue
```

Local-only folders: `account.kind = local`, no sync fields. Moving a message
between an IMAP folder and a local folder copies the bytes and, after
confirmation, removes the server copy.

## 6. Questions for you

1. One archive per profile, or one per account? (PST = one per store; I lean
   one per profile, accounts as top-level tree nodes.)
2. Accept SQLite as the container, or do you want a truly custom binary
   format for the sake of the project?
3. Is the IMAP mailbox cache the *same* file as the long-term archive, or two
   things (cache disposable, archive permanent)? Eudora treated local
   mailboxes as the truth; PST also. I suggest same format, two roles:
   `cache` (rebuildable from server) and `archive` (authoritative, never
   auto-pruned).
4. Encryption at rest needed in v1? (SQLCipher licence/packaging on
   FreeBSD/Windows is a cost.)
5. Max sizes you care about (messages, attachments, total)?
6. Must third-party tools read it? (Favors A, B.)
7. Import PST from Outlook (libpst) in scope later?
