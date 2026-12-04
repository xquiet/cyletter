# SPDX-License-Identifier: GPL-3.0-or-later
"""Archive schema, version 3."""

SCHEMA_VERSION = 5
# Formats a read-only open accepts as they are (nothing is upgraded there):
# 3 keeps the message bytes in the message row, 4 and 5 in message_raw (5
# only adds an outbox state, and a read-only open never looks at the outbox).
READABLE_VERSIONS = (3, 4, 5)
APPLICATION_ID = 0x45535044  # "ESPD", from the old name espedy; fixed, archives carry it

TABLES = """
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE account (
    id       INTEGER PRIMARY KEY,
    name     TEXT NOT NULL,
    kind     TEXT NOT NULL CHECK (kind IN ('imap', 'local')),
    settings TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE folder (
    id            INTEGER PRIMARY KEY,
    account_id    INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    parent_id     INTEGER REFERENCES folder(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    special_use   TEXT,
    remote_name   TEXT,
    uidvalidity   INTEGER,
    highestmodseq INTEGER,
    fetch_floor   INTEGER,                    -- UIDs below not downloaded yet
    UNIQUE (account_id, parent_id, name)
);

CREATE UNIQUE INDEX folder_remote ON folder(account_id, remote_name)
    WHERE remote_name IS NOT NULL;

CREATE TABLE label (
    id     INTEGER PRIMARY KEY,
    name   TEXT NOT NULL UNIQUE,
    colour TEXT NOT NULL DEFAULT '#808080'
);

CREATE TABLE message (
    id          INTEGER PRIMARY KEY,
    folder_id   INTEGER NOT NULL REFERENCES folder(id) ON DELETE CASCADE,
    uid         INTEGER,
    modseq      INTEGER,
    rfc822_hash TEXT NOT NULL,
    size        INTEGER NOT NULL,
    date        INTEGER,
    subject     TEXT NOT NULL DEFAULT '',
    sender      TEXT NOT NULL DEFAULT '',
    recipients  TEXT NOT NULL DEFAULT '',
    msgid       TEXT,
    in_reply_to TEXT,
    flags       TEXT NOT NULL DEFAULT '',
    label_id    INTEGER REFERENCES label(id) ON DELETE SET NULL,
    priority    INTEGER NOT NULL DEFAULT 3,
    preview     TEXT NOT NULL DEFAULT '',
    has_attach  INTEGER NOT NULL DEFAULT 0,
    UNIQUE (folder_id, uid)
);
-- The bytes of a message, verbatim (codec 'zlib': compressed, lossless).
-- A table of their own: a change of flags or folder rewrites the message
-- row, and with the bytes in it that meant rewriting a 20 MB mail to mark
-- it read.
CREATE TABLE message_raw (
    message_id  INTEGER PRIMARY KEY REFERENCES message(id) ON DELETE CASCADE,
    codec       TEXT NOT NULL DEFAULT 'none',
    raw         BLOB NOT NULL
);
CREATE INDEX message_folder_date ON message(folder_id, date);
CREATE INDEX message_folder_flags ON message(folder_id, flags);
CREATE INDEX message_msgid ON message(msgid);
CREATE INDEX message_hash ON message(rfc822_hash);

CREATE TABLE pending_op (
    id         INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    payload    TEXT NOT NULL,
    created    INTEGER NOT NULL
);
"""

# States of an outbox row: "queued" waits (until send_after); "sending" is
# claimed by a sender and with the SMTP server right now, so it can no longer
# be cancelled or edited; "sent" was accepted and only waits for its copy in
# the Sent folder; "failed" needs the user.
_OUTBOX_COLUMNS = """
    id         INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    mail_from  TEXT NOT NULL,
    rcpts      TEXT NOT NULL,
    subject    TEXT NOT NULL DEFAULT '',
    raw        BLOB NOT NULL,
    state      TEXT NOT NULL CHECK (state IN ('queued', 'sending', 'sent', 'failed')),
    attempts   INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created    INTEGER NOT NULL,
    send_after INTEGER NOT NULL DEFAULT 0     -- held until this time (send later)
"""

OUTBOX = "\nCREATE TABLE outbox (" + _OUTBOX_COLUMNS + ");\n"

# Indexes added after an archive format was fixed. They change no data and an
# older cyletter ignores them, so they are not a new format (which would stop
# older archive files from opening read-only): a writable open makes them
# when they are missing.
LATE_INDEXES = (
    "CREATE INDEX IF NOT EXISTS message_folder_flags ON message(folder_id, flags)",
)

# Upgrade steps: MIGRATIONS[v] turns a version v archive into version v + 1.
MIGRATIONS = {
    1: "ALTER TABLE outbox ADD COLUMN send_after INTEGER NOT NULL DEFAULT 0;",
    2: "ALTER TABLE folder ADD COLUMN fetch_floor INTEGER;",
    # the message bytes move to their own table (see message_raw above)
    3: ("CREATE TABLE message_raw ("
        "message_id INTEGER PRIMARY KEY REFERENCES message(id) ON DELETE CASCADE, "
        "codec TEXT NOT NULL DEFAULT 'none', raw BLOB NOT NULL)",
        "INSERT INTO message_raw(message_id, codec, raw) "
        "SELECT id, raw_codec, raw FROM message",
        "ALTER TABLE message DROP COLUMN raw",
        "ALTER TABLE message DROP COLUMN raw_codec"),
    # the outbox learns the state "sending"; a CHECK cannot be altered, so
    # the (small) table is made again
    4: ("CREATE TABLE outbox_new (" + _OUTBOX_COLUMNS + ")",
        "INSERT INTO outbox_new(id, account_id, mail_from, rcpts, subject, raw, "
        "state, attempts, last_error, created, send_after) "
        "SELECT id, account_id, mail_from, rcpts, subject, raw, state, attempts, "
        "last_error, created, send_after FROM outbox",
        "DROP TABLE outbox",
        "ALTER TABLE outbox_new RENAME TO outbox"),
}

# Derived data: dropped and rebuilt by Archive.reindex(); optional because the
# distribution's SQLCipher build may lack FTS5.
FTS = """
CREATE VIRTUAL TABLE message_fts USING fts5(
    subject, sender, recipients, body,
    tokenize='unicode61 remove_diacritics 2'
);
"""

TABLES = TABLES + OUTBOX
