# SPDX-License-Identifier: GPL-3.0-or-later
"""Encrypted SQLite archive (SQLCipher). One class for profile and user archives."""

import json
import logging
import os
import time
import zlib
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote

from sqlcipher3 import dbapi2 as sqlcipher

from . import kdf, schema
from .mimeinfo import parse_info

log = logging.getLogger(__name__)


MAX_QUERY_CHARS = 500
COMPRESS_MIN = 512          # smaller messages are stored as they are
COMPRESS_LEVEL = 3          # fast: mail text still shrinks to about a third
COMPRESS_KEEP = 0.9         # keep the compressed form only if at least 10% smaller


def _pack(raw: bytes):
    """Return ``(codec, blob)``; compression is lossless and per message."""
    if len(raw) >= COMPRESS_MIN:
        packed = zlib.compress(raw, COMPRESS_LEVEL)
        if len(packed) < len(raw) * COMPRESS_KEEP:
            return "zlib", packed
    return "none", raw


def _unpack(codec: str, blob) -> bytes:
    if codec == "none":
        return bytes(blob)
    if codec == "zlib":
        return zlib.decompress(blob)
    raise ArchiveError("unknown message codec: %s" % codec)


class ArchiveError(Exception):
    pass


class WrongPassphrase(ArchiveError):
    pass


class ArchiveExists(ArchiveError):
    pass


def _raw_key_pragma(key: bytes, salt: bytes | None = None) -> str:
    hexkey = key.hex() + (salt.hex() if salt is not None else "")
    return "x'%s'" % hexkey


class Archive:
    """Open handle on an encrypted archive file. Single writer."""

    def __init__(self, path, conn, key, salt, readonly=False):
        self.path = Path(path)
        self.readonly = readonly
        self._conn = conn
        self._key = key
        self._salt = salt
        self._depth = 0
        self.has_fts = self._probe_fts()
        # a format 3 file opened read-only still has the bytes in the row
        self._raw_in_row = conn.execute(
            "PRAGMA user_version").fetchone()[0] == 3

    # -- lifecycle ---------------------------------------------------------

    @classmethod
    def create(cls, path, passphrase, *, name="", role="profile",
               kdf_profile=kdf.DEFAULT_PROFILE):
        path = Path(path)
        if path.exists():
            raise ArchiveExists(str(path))
        if role not in ("profile", "user"):
            raise ValueError("role must be 'profile' or 'user'")
        salt = os.urandom(kdf.SALT_BYTES)
        key = kdf.derive_key(passphrase, salt, kdf.KDF_PROFILES[kdf_profile])
        # Create the file private from the first byte; SQLite gives its -wal and
        # -shm companions the same mode as the main file.
        try:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            raise ArchiveExists(str(path)) from None
        conn = sqlcipher.connect(str(path))
        try:
            conn.execute("PRAGMA key = \"%s\"" % _raw_key_pragma(key, salt))
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA application_id = %d" % schema.APPLICATION_ID)
            conn.executescript(schema.TABLES)
            conn.executemany(
                "INSERT INTO meta(key, value) VALUES (?, ?)",
                [("format_version", str(schema.SCHEMA_VERSION)),
                 ("role", role), ("name", name),
                 ("kdf_profile", str(kdf_profile)),
                 ("created", str(int(time.time())))])
            conn.execute("PRAGMA user_version = %d" % schema.SCHEMA_VERSION)
            try:
                conn.executescript(schema.FTS)
            except sqlcipher.OperationalError:
                pass  # FTS5 not compiled in; search falls back to LIKE
            conn.commit()
        except Exception:
            conn.close()
            path.unlink(missing_ok=True)
            raise
        arch = cls(path, conn, key, salt)
        log.info("created archive %s (format %d, KDF profile %d, FTS5 %s)", path,
                 schema.SCHEMA_VERSION, kdf_profile, "yes" if arch.has_fts else "no")
        return arch

    @classmethod
    def open(cls, path, passphrase, readonly=False, wait=5.0):
        """*readonly*: nothing in the file can change, so one of an older
        format is refused instead of being upgraded.
        *wait*: seconds a write waits for another connection that holds the
        write lock (a long import, a sync) before "database is locked"."""
        path = Path(path)
        with open(path, "rb") as fh:
            salt = fh.read(kdf.SALT_BYTES)
        if len(salt) != kdf.SALT_BYTES:
            raise ArchiveError("not an cyletter archive: %s" % path)
        for profile, params in kdf.KDF_PROFILES.items():
            key = kdf.derive_key(passphrase, salt, params)
            if readonly:
                conn = sqlcipher.connect(
                    "file:%s?mode=ro" % quote(str(path.resolve())), uri=True,
                    timeout=wait)
            else:
                conn = sqlcipher.connect(str(path), timeout=wait)
            try:
                conn.execute("PRAGMA key = \"%s\"" % _raw_key_pragma(key))
                conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
            except sqlcipher.DatabaseError:
                conn.close()
                continue
            conn.execute("PRAGMA foreign_keys = ON")
            try:
                if readonly:
                    conn.execute("PRAGMA query_only = ON")
                    version = conn.execute("PRAGMA user_version").fetchone()[0]
                    if version not in schema.READABLE_VERSIONS:
                        raise ArchiveError(
                            "archive format %d cannot be opened read-only by "
                            "this cyletter (%d)" % (version, schema.SCHEMA_VERSION))
                else:
                    cls._upgrade(conn)
                    with conn:
                        for statement in schema.LATE_INDEXES:
                            conn.execute(statement)
            except Exception:
                conn.close()
                raise
            arch = cls(path, conn, key, salt, readonly)
            log.info("opened archive %s (format %d, KDF profile %d, FTS5 %s)", path,
                     schema.SCHEMA_VERSION, profile, "yes" if arch.has_fts else "no")
            return arch
        log.warning("wrong passphrase for archive %s", path)
        raise WrongPassphrase(str(path))

    @staticmethod
    def _upgrade(conn):
        """Bring an older archive to SCHEMA_VERSION; refuse a newer one."""
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > schema.SCHEMA_VERSION:
            log.error("archive format %d is newer than this cyletter (%d)",
                      version, schema.SCHEMA_VERSION)
            raise ArchiveError("archive format %d is newer than this cyletter (%d)"
                               % (version, schema.SCHEMA_VERSION))
        if version == schema.SCHEMA_VERSION:
            return
        # One explicit transaction for all of it: the sqlite3 module opens
        # none by itself before a schema statement, and a step that fails
        # half way (disk full while the message bytes are moved) must leave
        # the archive exactly as it was, at its old version.
        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        try:
            while version < schema.SCHEMA_VERSION:
                log.info("migrating archive format %d to %d", version, version + 1)
                steps = schema.MIGRATIONS[version]
                for statement in (steps,) if isinstance(steps, str) else steps:
                    log.debug("migration SQL: %s", statement)
                    conn.execute(statement)
                version += 1
            conn.execute("UPDATE meta SET value = ? WHERE key = 'format_version'",
                         (str(version),))
            conn.execute("PRAGMA user_version = %d" % version)
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            log.error("archive migration failed; the archive is unchanged")
            raise
        log.info("archive is now format %d", version)

    def make_portable(self):
        """Leave WAL mode: the file then stands alone, and a read-only open
        needs no ``-wal``/``-shm`` companions beside it. For files that are
        written once and handed around (exports)."""
        self._conn.commit()
        self._conn.execute("PRAGMA journal_mode = DELETE").fetchone()

    def close(self):
        if self._conn is not None:
            self._conn.close()
            self._conn = None
            self._key = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def change_passphrase(self, new_passphrase, kdf_profile=kdf.DEFAULT_PROFILE):
        """Re-encrypt the whole file under a key from *new_passphrase*."""
        salt = os.urandom(kdf.SALT_BYTES)
        key = kdf.derive_key(new_passphrase, salt, kdf.KDF_PROFILES[kdf_profile])
        self._conn.execute("PRAGMA rekey = \"%s\"" % _raw_key_pragma(key, salt))
        self._set_meta("kdf_profile", str(kdf_profile))
        self._conn.commit()
        self._key, self._salt = key, salt
        log.info("archive passphrase changed (KDF profile %d)", kdf_profile)

    @property
    def derived_key(self) -> bytes:
        """Raw key, for opt-in storage in the OS keyring (unlock at login)."""
        return self._key

    @contextmanager
    def transaction(self):
        """Group writes atomically; nesting joins the outer transaction."""
        if self._depth:
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
            return
        self._depth = 1
        try:
            with self._conn:
                yield
        finally:
            self._depth = 0

    # -- metadata ----------------------------------------------------------

    def meta(self, key, default=None):
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default

    def set_meta(self, key, value):
        """Store a profile-wide value in the encrypted archive."""
        with self.transaction():
            self._set_meta(key, value)

    def _set_meta(self, key, value):
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))

    # -- structure ---------------------------------------------------------

    def add_account(self, name, kind="local", settings="{}"):
        with self.transaction():
            cur = self._conn.execute(
                "INSERT INTO account(name, kind, settings) VALUES (?, ?, ?)",
                (name, kind, settings))
        return cur.lastrowid

    def add_folder(self, account_id, name, parent_id=None, special_use=None,
                   remote_name=None):
        with self.transaction():
            cur = self._conn.execute(
                "INSERT INTO folder(account_id, parent_id, name, special_use, "
                "remote_name) VALUES (?, ?, ?, ?, ?)",
                (account_id, parent_id, name, special_use, remote_name))
        return cur.lastrowid

    def rename_account(self, account_id, name):
        with self.transaction():
            self._conn.execute(
                "UPDATE account SET name = ? WHERE id = ?", (name, account_id))

    def delete_account(self, account_id):
        """Remove an account with its folders, mail, queue and outbox."""
        with self.transaction():
            if self.has_fts:
                self._conn.execute(
                    "DELETE FROM message_fts WHERE rowid IN (SELECT m.id FROM "
                    "message m JOIN folder f ON f.id = m.folder_id "
                    "WHERE f.account_id = ?)", (account_id,))
            self._conn.execute("DELETE FROM account WHERE id = ?", (account_id,))

    def rename_folder(self, folder_id, name):
        with self.transaction():
            self._conn.execute(
                "UPDATE folder SET name = ? WHERE id = ?", (name, folder_id))

    def folder_subtree(self, folder_id):
        """Ids of a folder and every folder below it."""
        return [r[0] for r in self._conn.execute(
            "WITH RECURSIVE sub(id) AS (SELECT id FROM folder WHERE id = ? "
            "UNION SELECT f.id FROM folder f JOIN sub ON f.parent_id = sub.id) "
            "SELECT id FROM sub", (folder_id,))]

    def delete_folder(self, folder_id):
        """Remove a folder, the folders below it and all their mail."""
        with self.transaction():
            for fid in self.folder_subtree(folder_id):
                self.clear_folder(fid)
            self._conn.execute("DELETE FROM folder WHERE id = ?", (folder_id,))

    def remote_folders(self, account_id):
        """``[(folder_id, remote_name)]`` of the folders that mirror one on
        the server."""
        return self._conn.execute(
            "SELECT id, remote_name FROM folder WHERE account_id = ? "
            "AND remote_name IS NOT NULL", (account_id,)).fetchall()

    def detach_folder(self, folder_id):
        """The folder mirrors nothing on the server any more: it stays as a
        plain node of the tree (for the folders below it), without a server
        name, a role or a sync state."""
        with self.transaction():
            self._conn.execute(
                "UPDATE folder SET remote_name = NULL, special_use = NULL, "
                "uidvalidity = NULL, highestmodseq = NULL, fetch_floor = NULL "
                "WHERE id = ?", (folder_id,))

    def empty_containers(self, account_id):
        """Ids of folders that mirror nothing, hold no mail and have no
        folder below them: what is left of a tree whose leaves went away."""
        return [r[0] for r in self._conn.execute(
            "SELECT f.id FROM folder f WHERE f.account_id = ? "
            "AND f.remote_name IS NULL "
            "AND NOT EXISTS (SELECT 1 FROM folder c WHERE c.parent_id = f.id) "
            "AND NOT EXISTS (SELECT 1 FROM message m WHERE m.folder_id = f.id)",
            (account_id,))]

    def count_messages(self, folder_ids):
        return sum(self.folder_signature(fid)[0] for fid in folder_ids)

    def folder_by_remote(self, account_id, remote_name):
        row = self._conn.execute(
            "SELECT id FROM folder WHERE account_id = ? AND remote_name = ?",
            (account_id, remote_name)).fetchone()
        return row[0] if row else None

    def folder_child(self, account_id, parent_id, name):
        row = self._conn.execute(
            "SELECT id FROM folder WHERE account_id = ? AND name = ? AND "
            "parent_id IS ?", (account_id, name, parent_id)).fetchone()
        return row[0] if row else None

    def folder_sync_state(self, folder_id):
        """Return (uidvalidity, highestmodseq); either may be None."""
        return tuple(self._conn.execute(
            "SELECT uidvalidity, highestmodseq FROM folder WHERE id = ?",
            (folder_id,)).fetchone())

    def set_folder_sync_state(self, folder_id, uidvalidity, highestmodseq):
        with self.transaction():
            self._conn.execute(
                "UPDATE folder SET uidvalidity = ?, highestmodseq = ? "
                "WHERE id = ?", (uidvalidity, highestmodseq, folder_id))

    def folder_signature(self, folder_id):
        """``(message count, highest id)``: changes whenever mail is added."""
        return tuple(self._conn.execute(
            "SELECT count(*), max(id) FROM message WHERE folder_id = ?",
            (folder_id,)).fetchone())

    def folder_floor(self, folder_id):
        """Lowest UID downloaded when older server mail was left out, else None."""
        return self._conn.execute(
            "SELECT fetch_floor FROM folder WHERE id = ?", (folder_id,)).fetchone()[0]

    def set_folder_floor(self, folder_id, uid):
        with self.transaction():
            self._conn.execute("UPDATE folder SET fetch_floor = ? WHERE id = ?",
                               (uid, folder_id))

    def accounts(self):
        return self._conn.execute(
            "SELECT id, name, kind FROM account ORDER BY id").fetchall()

    def find_account(self, name):
        row = self._conn.execute(
            "SELECT id FROM account WHERE name = ?", (name,)).fetchone()
        return row[0] if row else None

    def folder_paths(self, account_id):
        """Return ``[(folder_id, "A/B", special_use, message_count)]``."""
        rows = {fid: (parent, name, su) for fid, parent, name, su in
                self._conn.execute(
                    "SELECT id, parent_id, name, special_use FROM folder "
                    "WHERE account_id = ?", (account_id,))}
        counts = dict(self._conn.execute(
            "SELECT folder_id, count(*) FROM message GROUP BY folder_id"))
        out = []
        for fid, (parent, name, su) in rows.items():
            parts, cur = [name], parent
            while cur is not None:
                cur_parent, cur_name, _ = rows[cur]
                parts.append(cur_name)
                cur = cur_parent
            out.append((fid, "/".join(reversed(parts)), su, counts.get(fid, 0)))
        return sorted(out, key=lambda r: r[1].lower())

    def folder_unread(self) -> dict:
        """``{folder_id: unread messages}`` for the folders that have any.
        Answered from the (folder_id, flags) index alone, without reading
        a message row."""
        return dict(self._conn.execute(
            "SELECT folder_id, count(*) FROM message "
            "WHERE instr(' ' || coalesce(flags, '') || ' ', ?) = 0 "
            "GROUP BY folder_id", (" \\Seen ",)))

    def folders(self, account_id):
        return self._conn.execute(
            "SELECT id, parent_id, name, special_use FROM folder "
            "WHERE account_id = ? ORDER BY name", (account_id,)).fetchall()

    # -- messages ----------------------------------------------------------

    def add_message(self, folder_id, raw: bytes, *, uid=None, flags="",
                    modseq=None):
        info = parse_info(raw)
        codec, blob = _pack(raw)
        with self.transaction():
            cur = self._conn.execute(
                "INSERT INTO message(folder_id, uid, modseq, rfc822_hash, size, "
                "date, subject, sender, recipients, msgid, in_reply_to, flags, "
                "preview, has_attach) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (folder_id, uid, modseq, info.rfc822_hash, info.size,
                 info.date, info.subject, info.sender, info.recipients,
                 info.msgid, info.in_reply_to, flags, info.preview,
                 int(info.has_attach)))
            mid = cur.lastrowid
            self._conn.execute(
                "INSERT INTO message_raw(message_id, codec, raw) VALUES (?, ?, ?)",
                (mid, codec, blob))
            if self.has_fts:
                self._conn.execute(
                    "INSERT INTO message_fts(rowid, subject, sender, "
                    "recipients, body) VALUES (?, ?, ?, ?, ?)",
                    (mid, info.subject, info.sender, info.recipients,
                     info.body_text))
        return mid

    def list_messages(self, folder_id):
        return self._conn.execute(
            "SELECT id, uid, date, subject, sender, flags, has_attach "
            "FROM message WHERE folder_id = ? ORDER BY date, id",
            (folder_id,)).fetchall()

    def newest_messages(self, folder_id, limit):
        """Up to *limit* rows like `list_messages`, newest first. The limit
        is in the query: a list never costs more than what it shows."""
        return self._conn.execute(
            "SELECT id, uid, date, subject, sender, flags, has_attach "
            "FROM message WHERE folder_id = ? ORDER BY date DESC, id DESC "
            "LIMIT ?", (folder_id, limit)).fetchall()

    def message_size(self, message_id) -> int:
        """Size in bytes of the message as received; 0 when it is gone."""
        row = self._conn.execute(
            "SELECT size FROM message WHERE id = ?", (message_id,)).fetchone()
        return row[0] if row else 0

    def message_row(self, message_id):
        return self._conn.execute(
            "SELECT id, folder_id, uid, date, subject, sender, recipients, "
            "flags, has_attach FROM message WHERE id = ?",
            (message_id,)).fetchone()

    def raw_message(self, message_id) -> bytes:
        row = self._conn.execute(
            "SELECT raw_codec, raw FROM message WHERE id = ?"
            if self._raw_in_row else
            "SELECT codec, raw FROM message_raw WHERE message_id = ?",
            (message_id,)).fetchone()
        if row is None:
            raise KeyError(message_id)
        return _unpack(row[0], row[1])

    def delete_message(self, message_id):
        with self.transaction():
            self._conn.execute("DELETE FROM message WHERE id = ?", (message_id,))
            if self.has_fts:
                self._conn.execute(
                    "DELETE FROM message_fts WHERE rowid = ?", (message_id,))

    # -- user actions and the offline queue ----------------------------------

    def message_location(self, message_id):
        """Return ``(folder_id, uid, flags)`` or None."""
        return self._conn.execute(
            "SELECT folder_id, uid, flags FROM message WHERE id = ?",
            (message_id,)).fetchone()

    def folder_info(self, folder_id):
        """Return a dict with account_id, kind, name, special_use, remote_name,
        uidvalidity, or None."""
        row = self._conn.execute(
            "SELECT f.account_id, a.kind, f.name, f.special_use, f.remote_name, "
            "f.uidvalidity FROM folder f JOIN account a ON a.id = f.account_id "
            "WHERE f.id = ?", (folder_id,)).fetchone()
        if row is None:
            return None
        return dict(zip(("account_id", "kind", "name", "special_use",
                         "remote_name", "uidvalidity"), row))

    def special_folder(self, account_id, special_use):
        row = self._conn.execute(
            "SELECT id FROM folder WHERE account_id = ? AND special_use = ?",
            (account_id, special_use)).fetchone()
        return row[0] if row else None

    def set_flags_local(self, message_id, flags):
        with self.transaction():
            self._conn.execute(
                "UPDATE message SET flags = ? WHERE id = ?", (flags, message_id))

    def move_local(self, message_id, dest_folder_id):
        with self.transaction():
            self._conn.execute(
                "UPDATE message SET folder_id = ? WHERE id = ?",
                (dest_folder_id, message_id))

    def queue_op(self, account_id, kind, payload):
        with self.transaction():
            cur = self._conn.execute(
                "INSERT INTO pending_op(account_id, kind, payload, created) "
                "VALUES (?, ?, ?, ?)",
                (account_id, kind, json.dumps(payload), int(time.time())))
        return cur.lastrowid

    def pending_ops(self, account_id=None):
        sql = "SELECT id, account_id, kind, payload FROM pending_op"
        args = ()
        if account_id is not None:
            sql += " WHERE account_id = ?"
            args = (account_id,)
        return [(i, a, k, json.loads(p)) for i, a, k, p in
                self._conn.execute(sql + " ORDER BY id", args)]

    def delete_op(self, op_id):
        with self.transaction():
            self._conn.execute("DELETE FROM pending_op WHERE id = ?", (op_id,))

    # -- outgoing mail -------------------------------------------------------

    def queue_outgoing(self, account_id, mail_from, rcpts, raw: bytes, subject="",
                       send_after=None):
        """*send_after*: epoch seconds the message is held until (default: now)."""
        now = int(time.time())
        with self.transaction():
            cur = self._conn.execute(
                "INSERT INTO outbox(account_id, mail_from, rcpts, subject, raw, "
                "state, created, send_after) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?)",
                (account_id, mail_from, json.dumps(list(rcpts)), subject, raw,
                 now, now if send_after is None else int(send_after)))
        return cur.lastrowid

    def outbox_items(self, account_id=None, state=None):
        """Return dicts (no raw bytes) ordered oldest first."""
        sql = ("SELECT id, account_id, mail_from, rcpts, subject, state, "
               "attempts, last_error, created, send_after FROM outbox")
        where, args = [], []
        if account_id is not None:
            where.append("account_id = ?")
            args.append(account_id)
        if state is not None:
            where.append("state = ?")
            args.append(state)
        if where:
            sql += " WHERE " + " AND ".join(where)
        keys = ("id", "account_id", "mail_from", "rcpts", "subject", "state",
                "attempts", "last_error", "created", "send_after")
        out = []
        for row in self._conn.execute(sql + " ORDER BY id", args):
            d = dict(zip(keys, row))
            d["rcpts"] = json.loads(d["rcpts"])
            out.append(d)
        return out

    def outbox_raw(self, outbox_id) -> bytes:
        row = self._conn.execute(
            "SELECT raw FROM outbox WHERE id = ?", (outbox_id,)).fetchone()
        if row is None:
            raise KeyError(outbox_id)
        return bytes(row[0])

    def outbox_update(self, outbox_id, *, state=None, error=None, attempt=False,
                      send_after=None):
        with self.transaction():
            if send_after is not None:
                self._conn.execute(
                    "UPDATE outbox SET send_after = ? WHERE id = ?",
                    (int(send_after), outbox_id))
            if state is not None:
                self._conn.execute(
                    "UPDATE outbox SET state = ? WHERE id = ?", (state, outbox_id))
            if error is not None:
                self._conn.execute(
                    "UPDATE outbox SET last_error = ? WHERE id = ?",
                    (error, outbox_id))
            if attempt:
                self._conn.execute(
                    "UPDATE outbox SET attempts = attempts + 1 WHERE id = ?",
                    (outbox_id,))

    def outbox_delete(self, outbox_id):
        with self.transaction():
            self._conn.execute("DELETE FROM outbox WHERE id = ?", (outbox_id,))

    def outbox_claim(self, outbox_id, now) -> bool:
        """Take a due, queued message for sending: it becomes "sending" and
        True is returned, in one statement, so that neither a second sender
        nor a cancel or an edit from another connection can also have it.
        False: it is gone, held again, or somebody else's."""
        with self.transaction():
            cur = self._conn.execute(
                "UPDATE outbox SET state = 'sending' WHERE id = ? "
                "AND state = 'queued' AND send_after <= ?", (outbox_id, int(now)))
            return cur.rowcount == 1

    def outbox_drop_waiting(self, outbox_id) -> bool:
        """Delete a message that has not left yet ("queued" or "failed");
        True when it was. One that is being sent or was sent stays."""
        with self.transaction():
            cur = self._conn.execute(
                "DELETE FROM outbox WHERE id = ? AND state IN ('queued', 'failed')",
                (outbox_id,))
            return cur.rowcount == 1

    def outbox_hold(self, outbox_id, send_after) -> bool:
        """Change when a waiting message may go out; False when it is not
        waiting any more (being sent, sent, or gone)."""
        with self.transaction():
            cur = self._conn.execute(
                "UPDATE outbox SET send_after = ? WHERE id = ? "
                "AND state IN ('queued', 'failed')", (int(send_after), outbox_id))
            return cur.rowcount == 1

    def outbox_next_due(self, after=0):
        """Earliest send time of a queued message held past *after*, or None."""
        return self._conn.execute(
            "SELECT min(send_after) FROM outbox WHERE state = 'queued' "
            "AND send_after > ?", (int(after),)).fetchone()[0]

    # -- IMAP mirror support -------------------------------------------------

    def local_messages(self, folder_id):
        """Return ``{uid: (flags, modseq)}`` for server-mirrored messages."""
        return {uid: (flags, modseq) for uid, flags, modseq in
                self._conn.execute(
                    "SELECT uid, flags, modseq FROM message "
                    "WHERE folder_id = ? AND uid IS NOT NULL", (folder_id,))}

    def update_message_flags(self, folder_id, uid, flags, modseq):
        with self.transaction():
            self._conn.execute(
                "UPDATE message SET flags = ?, modseq = ? "
                "WHERE folder_id = ? AND uid = ?", (flags, modseq, folder_id, uid))

    def delete_by_uids(self, folder_id, uids):
        with self.transaction():
            for uid in uids:
                row = self._conn.execute(
                    "SELECT id FROM message WHERE folder_id = ? AND uid = ?",
                    (folder_id, uid)).fetchone()
                if row:
                    self.delete_message(row[0])

    def clear_folder(self, folder_id, keep_unsynced=False):
        """Drop the mail of a folder. *keep_unsynced* spares the rows the
        server never had (no UID: drafts saved here, waiting to be uploaded)."""
        with self.transaction():
            if keep_unsynced:
                if self.has_fts:
                    self._conn.execute(
                        "DELETE FROM message_fts WHERE rowid IN (SELECT id FROM "
                        "message WHERE folder_id = ? AND uid IS NOT NULL)",
                        (folder_id,))
                self._conn.execute(
                    "DELETE FROM message WHERE folder_id = ? AND uid IS NOT NULL",
                    (folder_id,))
            else:
                if self.has_fts:
                    self._conn.execute(
                        "DELETE FROM message_fts WHERE rowid IN "
                        "(SELECT id FROM message WHERE folder_id = ?)", (folder_id,))
                self._conn.execute(
                    "DELETE FROM message WHERE folder_id = ?", (folder_id,))
            self._conn.execute(
                "UPDATE folder SET fetch_floor = NULL WHERE id = ?", (folder_id,))

    # -- search ------------------------------------------------------------

    def search(self, text, limit=200):
        """Return message ids matching *text* (FTS5 if present, else LIKE).

        The query is user input: it is bounded and never reaches SQL as code.
        """
        text = str(text)[:MAX_QUERY_CHARS]
        if not text.strip():
            return []
        try:
            return self._search(text, limit)
        except sqlcipher.OperationalError:      # e.g. malformed FTS expression
            return []

    def _search(self, text, limit):
        if self.has_fts:
            phrase = '"%s"' % text.replace('"', '""')
            rows = self._conn.execute(
                "SELECT rowid FROM message_fts WHERE message_fts MATCH ? "
                "ORDER BY rank LIMIT ?", (phrase, limit)).fetchall()
        else:
            like = "%" + (text.replace("\\", "\\\\").replace("%", "\\%")
                          .replace("_", "\\_")) + "%"
            rows = self._conn.execute(
                "SELECT id FROM message WHERE subject LIKE ? ESCAPE '\\' "
                "OR sender LIKE ? ESCAPE '\\' OR recipients LIKE ? ESCAPE '\\' "
                "OR preview LIKE ? ESCAPE '\\' LIMIT ?",
                (like, like, like, like, limit)).fetchall()
        return [r[0] for r in rows]

    def reindex(self):
        """Rebuild the derived search index from stored raw messages."""
        if not self.has_fts:
            return
        log.info("rebuilding the search index")
        with self.transaction():
            self._conn.execute("DELETE FROM message_fts")
            # one message in memory at a time, not the whole archive
            ids = [r[0] for r in self._conn.execute("SELECT id FROM message")]
            for mid in ids:
                info = parse_info(self.raw_message(mid))
                self._conn.execute(
                    "INSERT INTO message_fts(rowid, subject, sender, "
                    "recipients, body) VALUES (?, ?, ?, ?, ?)",
                    (mid, info.subject, info.sender, info.recipients,
                     info.body_text))

    # -- internals ---------------------------------------------------------

    def _probe_fts(self):
        row = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name = 'message_fts'").fetchone()
        return row is not None
