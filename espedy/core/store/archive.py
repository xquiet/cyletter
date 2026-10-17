# SPDX-License-Identifier: GPL-3.0-or-later
"""Encrypted SQLite archive (SQLCipher). One class for profile and user archives."""

import os
import time
from pathlib import Path

from sqlcipher3 import dbapi2 as sqlcipher

from . import kdf, schema
from .mimeinfo import parse_info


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

    def __init__(self, path, conn, key, salt):
        self.path = Path(path)
        self._conn = conn
        self._key = key
        self._salt = salt
        self.has_fts = self._probe_fts()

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
        return cls(path, conn, key, salt)

    @classmethod
    def open(cls, path, passphrase):
        path = Path(path)
        with open(path, "rb") as fh:
            salt = fh.read(kdf.SALT_BYTES)
        if len(salt) != kdf.SALT_BYTES:
            raise ArchiveError("not an espedy archive: %s" % path)
        for params in kdf.KDF_PROFILES.values():
            key = kdf.derive_key(passphrase, salt, params)
            conn = sqlcipher.connect(str(path))
            try:
                conn.execute("PRAGMA key = \"%s\"" % _raw_key_pragma(key))
                conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
            except sqlcipher.DatabaseError:
                conn.close()
                continue
            conn.execute("PRAGMA foreign_keys = ON")
            return cls(path, conn, key, salt)
        raise WrongPassphrase(str(path))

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

    @property
    def derived_key(self) -> bytes:
        """Raw key, for opt-in storage in the OS keyring (unlock at login)."""
        return self._key

    # -- metadata ----------------------------------------------------------

    def meta(self, key, default=None):
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default

    def _set_meta(self, key, value):
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))

    # -- structure ---------------------------------------------------------

    def add_account(self, name, kind="local", settings="{}"):
        cur = self._conn.execute(
            "INSERT INTO account(name, kind, settings) VALUES (?, ?, ?)",
            (name, kind, settings))
        self._conn.commit()
        return cur.lastrowid

    def add_folder(self, account_id, name, parent_id=None, special_use=None):
        cur = self._conn.execute(
            "INSERT INTO folder(account_id, parent_id, name, special_use) "
            "VALUES (?, ?, ?, ?)", (account_id, parent_id, name, special_use))
        self._conn.commit()
        return cur.lastrowid

    def folders(self, account_id):
        return self._conn.execute(
            "SELECT id, parent_id, name, special_use FROM folder "
            "WHERE account_id = ? ORDER BY name", (account_id,)).fetchall()

    # -- messages ----------------------------------------------------------

    def add_message(self, folder_id, raw: bytes, *, uid=None, flags=""):
        info = parse_info(raw)
        with self._conn:
            cur = self._conn.execute(
                "INSERT INTO message(folder_id, uid, rfc822_hash, size, date, "
                "subject, sender, recipients, msgid, in_reply_to, flags, "
                "preview, has_attach, raw) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (folder_id, uid, info.rfc822_hash, info.size, info.date,
                 info.subject, info.sender, info.recipients, info.msgid,
                 info.in_reply_to, flags, info.preview, int(info.has_attach),
                 raw))
            mid = cur.lastrowid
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

    def raw_message(self, message_id) -> bytes:
        row = self._conn.execute(
            "SELECT raw FROM message WHERE id = ?", (message_id,)).fetchone()
        if row is None:
            raise KeyError(message_id)
        return bytes(row[0])

    def delete_message(self, message_id):
        with self._conn:
            self._conn.execute("DELETE FROM message WHERE id = ?", (message_id,))
            if self.has_fts:
                self._conn.execute(
                    "DELETE FROM message_fts WHERE rowid = ?", (message_id,))

    # -- search ------------------------------------------------------------

    def search(self, text, limit=200):
        """Return message ids matching *text* (FTS5 if present, else LIKE)."""
        if self.has_fts:
            phrase = '"%s"' % text.replace('"', '""')
            rows = self._conn.execute(
                "SELECT rowid FROM message_fts WHERE message_fts MATCH ? "
                "ORDER BY rank LIMIT ?", (phrase, limit)).fetchall()
        else:
            like = "%" + text.replace("%", "\\%").replace("_", "\\_") + "%"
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
        with self._conn:
            self._conn.execute("DELETE FROM message_fts")
            for mid, raw in self._conn.execute(
                    "SELECT id, raw FROM message").fetchall():
                info = parse_info(bytes(raw))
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
