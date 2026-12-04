# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path

import pytest

from cyletter.core.store import Archive, ArchiveExists, WrongPassphrase, kdf

MAIL = (b"From: Ada <ada@example.org>\r\nTo: bob@example.org\r\n"
        b"Subject: Hello wumpus\r\nDate: Sat, 17 Oct 2026 10:00:00 +0000\r\n"
        b"Message-ID: <1@example.org>\r\nContent-Type: text/plain\r\n\r\n"
        b"The quick brown fox jumps over the lazy dog.\r\n")


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


@pytest.fixture
def arch(tmp_path):
    a = Archive.create(tmp_path / "t.cyletter", "pw", name="t")
    yield a
    a.close()


def _populate(a):
    acc = a.add_account("local", "local")
    fol = a.add_folder(acc, "Inbox")
    return fol, a.add_message(fol, MAIL, uid=None)


def test_roundtrip_and_ciphertext(tmp_path):
    p = tmp_path / "a.cyletter"
    with Archive.create(p, "pw") as a:
        fol, mid = _populate(a)
    blob = p.read_bytes()
    assert b"SQLite format" not in blob and b"wumpus" not in blob
    with Archive.open(p, "pw") as a:
        assert a.raw_message(mid) == MAIL
        assert a.list_messages(fol)[0][3] == "Hello wumpus"
        assert a.meta("role") == "profile"


def test_wrong_passphrase(tmp_path):
    p = tmp_path / "a.cyletter"
    Archive.create(p, "pw").close()
    with pytest.raises(WrongPassphrase):
        Archive.open(p, "nope")


def test_create_refuses_existing(tmp_path):
    p = tmp_path / "a.cyletter"
    Archive.create(p, "pw").close()
    with pytest.raises(ArchiveExists):
        Archive.create(p, "pw")


def test_search(arch):
    _, mid = _populate(arch)
    assert arch.search("wumpus") == [mid]
    assert arch.search("lazy dog") == [mid] or not arch.has_fts
    assert arch.search("absent") == []
    arch.delete_message(mid)
    assert arch.search("wumpus") == []


def test_change_passphrase(tmp_path):
    p = tmp_path / "a.cyletter"
    a = Archive.create(p, "old")
    _, mid = _populate(a)
    a.change_passphrase("new")
    a.close()
    with pytest.raises(WrongPassphrase):
        Archive.open(p, "old")
    with Archive.open(p, "new") as a:
        assert a.raw_message(mid) == MAIL


def test_user_archive_role(tmp_path):
    with Archive.create(tmp_path / "u.cyletter", "x", name="Trip", role="user") as a:
        assert (a.meta("role"), a.meta("name")) == ("user", "Trip")


def test_compression_is_lossless_and_only_when_it_helps(tmp_path):
    import os
    big = b"Subject: big\r\n\r\n" + b"compressible text " * 5000
    noise = b"Subject: noise\r\n\r\n" + os.urandom(4000)
    tiny = b"Subject: t\r\n\r\nx"
    with Archive.create(tmp_path / "c.cyletter", "pw") as a:
        acc = a.add_account("l", "local")
        f = a.add_folder(acc, "F")
        ids = [a.add_message(f, m) for m in (big, noise, tiny)]
        codecs = [r[0] for r in a._conn.execute(
            "SELECT codec FROM message_raw ORDER BY message_id")]
        assert codecs == ["zlib", "none", "none"]
        stored = a._conn.execute(
            "SELECT length(raw) FROM message_raw WHERE message_id = ?",
            (ids[0],)).fetchone()[0]
        assert stored < len(big) // 5
        assert [a.raw_message(i) for i in ids] == [big, noise, tiny]
        a.reindex()                                  # must read compressed rows
        assert a.raw_message(ids[0]) == big


def test_outbox_send_after_and_next_due(arch):
    acc = arch.add_account("home", "imap")
    now_id = arch.queue_outgoing(acc, "a@x.org", ["b@x.org"], b"x", "now")
    later = arch.queue_outgoing(acc, "a@x.org", ["b@x.org"], b"y", "later",
                                send_after=4_000_000_000)
    items = {i["id"]: i for i in arch.outbox_items()}
    assert items[now_id]["send_after"] == items[now_id]["created"]
    assert items[later]["send_after"] == 4_000_000_000
    assert arch.outbox_next_due(0) == items[now_id]["send_after"]
    assert arch.outbox_next_due(items[now_id]["send_after"]) == 4_000_000_000
    arch.outbox_update(later, state="failed")
    assert arch.outbox_next_due(items[now_id]["send_after"]) is None
    arch.outbox_update(later, state="queued", send_after=5)
    assert arch.outbox_items(state="queued")[-1]["send_after"] == 5


def to_format_3(arch):
    """Reshape a fresh archive into format 3: the message bytes in the
    message row (raw_codec, raw), no message_raw table."""
    c = arch._conn
    c.commit()
    c.execute("ALTER TABLE message ADD COLUMN raw_codec TEXT NOT NULL DEFAULT 'none'")
    c.execute("ALTER TABLE message ADD COLUMN raw BLOB NOT NULL DEFAULT x''")
    c.execute("UPDATE message SET (raw_codec, raw) = (SELECT codec, raw FROM "
              "message_raw WHERE message_id = message.id)")
    c.execute("DROP TABLE message_raw")
    c.execute("UPDATE meta SET value = '3' WHERE key = 'format_version'")
    c.execute("PRAGMA user_version = 3")
    c.commit()


BIG = b"Subject: big\r\n\r\n" + b"compressible text " * 5000


def format_3_file(path):
    """A format 3 archive with three messages; returns (folder id, ids)."""
    with Archive.create(path, "pw") as a:
        acc = a.add_account("srv", "imap")
        f = a.add_folder(acc, "INBOX", remote_name="INBOX")
        ids = [a.add_message(f, raw, uid=n, flags=flags) for n, (raw, flags) in
               enumerate([(BIG, "\\Seen"), (b"Subject: s\r\n\r\nsmall", ""),
                          (b"\x00\xff raw 8-bit \r\n", "\\Flagged")], 1)]
        to_format_3(a)
        a.make_portable()
    return f, ids


def test_format_3_is_migrated_with_every_byte_kept(tmp_path):
    from cyletter.core.store import schema
    path = tmp_path / "old.cyletter"
    f, ids = format_3_file(path)
    with Archive.open(path, "pw") as a:
        assert a._conn.execute("PRAGMA user_version").fetchone()[0] == \
            schema.SCHEMA_VERSION
        assert a.meta("format_version") == str(schema.SCHEMA_VERSION)
        columns = [r[1] for r in a._conn.execute("PRAGMA table_info(message)")]
        assert "raw" not in columns and "raw_codec" not in columns
        assert a.raw_message(ids[0]) == BIG
        assert a.raw_message(ids[1]) == b"Subject: s\r\n\r\nsmall"
        assert a.raw_message(ids[2]) == b"\x00\xff raw 8-bit \r\n"
        assert sorted((r[1], r[5]) for r in a.list_messages(f)) == \
            [(1, "\\Seen"), (2, ""), (3, "\\Flagged")]
        assert a._conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert a._conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        # the bytes go with their message
        a.delete_message(ids[0])
        assert a._conn.execute("SELECT count(*) FROM message_raw").fetchone()[0] == 2
        new = a.add_message(f, BIG, uid=9)
        assert a.raw_message(new) == BIG
    with Archive.open(path, "pw") as a:                 # and it stays migrated
        assert a.raw_message(new) == BIG


def test_format_3_file_opens_read_only_as_it_is(tmp_path):
    """Archive files written before format 4 (exports) must stay readable
    without being changed."""
    path = tmp_path / "old.cyletter"
    f, ids = format_3_file(path)
    before = path.read_bytes()
    with Archive.open(path, "pw", readonly=True) as a:
        assert a.raw_message(ids[0]) == BIG
        assert a.raw_message(ids[2]) == b"\x00\xff raw 8-bit \r\n"
        assert len(a.list_messages(f)) == 3 and a.folder_unread() == {f: 2}
        with pytest.raises(KeyError):
            a.raw_message(999)
    assert path.read_bytes() == before


def test_failed_migration_leaves_the_archive_as_it_was(tmp_path, monkeypatch):
    from cyletter.core.store import schema
    from cyletter.core.store.archive import sqlcipher
    path = tmp_path / "old.cyletter"
    f, ids = format_3_file(path)
    steps = schema.MIGRATIONS[3]
    # the bytes are copied, then the next step fails
    monkeypatch.setitem(schema.MIGRATIONS, 3,
                        steps[:2] + ("ALTER TABLE no_such_table DROP COLUMN x",))
    with pytest.raises(sqlcipher.OperationalError):
        Archive.open(path, "pw")
    with Archive.open(path, "pw", readonly=True) as a:  # still format 3, whole
        assert a._conn.execute("PRAGMA user_version").fetchone()[0] == 3
        assert a.raw_message(ids[0]) == BIG
        tables = {r[0] for r in a._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert "message_raw" not in tables
    monkeypatch.setitem(schema.MIGRATIONS, 3, steps)
    with Archive.open(path, "pw") as a:                 # the real one then works
        assert a.raw_message(ids[0]) == BIG and len(a.list_messages(f)) == 3


def test_flag_change_does_not_rewrite_the_message_bytes(tmp_path):
    """What format 4 is for: the row that changes holds no message bytes."""
    import os
    with Archive.create(tmp_path / "a.cyletter", "pw") as a:
        f = a.add_folder(a.add_account("srv", "imap"), "INBOX")
        mid = a.add_message(f, b"Subject: x\r\n\r\n" + os.urandom(2_000_000), uid=1)
        a._conn.commit()
        wal = Path(str(a.path) + "-wal")
        a._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        a.update_message_flags(f, 1, "\\Seen", None)
        assert wal.stat().st_size < 200_000, wal.stat().st_size    # not 2 MB
        assert len(a.raw_message(mid)) > 2_000_000


def test_version_1_archive_is_upgraded_and_newer_refused(tmp_path):
    from cyletter.core.store import ArchiveError, schema
    path = tmp_path / "old.cyletter"
    a = Archive.create(path, "pw")
    acc = a.add_account("home", "imap")
    # turn it into what cyletter 1 wrote: no send_after, no fetch_floor
    to_format_3(a)
    a._conn.execute("ALTER TABLE outbox DROP COLUMN send_after")
    a._conn.execute("ALTER TABLE folder DROP COLUMN fetch_floor")
    fid = a.add_folder(acc, "INBOX", remote_name="INBOX")
    a._conn.execute("INSERT INTO outbox(account_id, mail_from, rcpts, raw, state, "
                    "created) VALUES (?, 'a@x.org', '[\"b@x.org\"]', x'00', "
                    "'queued', 7)", (acc,))
    a._conn.execute("UPDATE meta SET value = '1' WHERE key = 'format_version'")
    a._conn.execute("PRAGMA user_version = 1")
    a._conn.commit()
    a.close()
    with Archive.open(path, "pw") as b:
        (item,) = b.outbox_items()
        assert item["send_after"] == 0                  # old mail: due at once
        assert b.folder_floor(fid) is None              # mirrored in full
        assert b.meta("format_version") == str(schema.SCHEMA_VERSION)
        assert b._conn.execute("PRAGMA user_version").fetchone()[0] == \
            schema.SCHEMA_VERSION
        b._conn.execute("PRAGMA user_version = %d" % (schema.SCHEMA_VERSION + 1))
        b._conn.commit()
    with pytest.raises(ArchiveError, match="newer"):
        Archive.open(path, "pw")


def test_unread_index_is_added_to_an_older_archive_without_a_new_format(tmp_path):
    """The (folder_id, flags) index is no format change: an archive made
    before it gets it at the next writable open and keeps its version, so
    older archive files still open read-only."""
    from cyletter.core.store import schema
    path = tmp_path / "old.cyletter"
    with Archive.create(path, "pw") as a:
        acc = a.add_account("srv", "imap")
        f = a.add_folder(acc, "INBOX")
        a.add_message(f, b"Subject: a\r\n\r\nx", uid=1)
        a.add_message(f, b"Subject: b\r\n\r\nx", uid=2, flags="\\Seen \\Flagged")
        a.add_message(f, b"Subject: c\r\n\r\nx", uid=3, flags="\\SeenNot")
        with a.transaction():
            a._conn.execute("DROP INDEX message_folder_flags")
        a.make_portable()

    def indexes(arch):
        return {r[0] for r in arch._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'")}
    with Archive.open(path, "pw", readonly=True) as a:      # works without it
        assert "message_folder_flags" not in indexes(a)
        assert a.folder_unread() == {f: 2}
    with Archive.open(path, "pw") as a:
        assert "message_folder_flags" in indexes(a)
        assert a._conn.execute("PRAGMA user_version").fetchone()[0] == \
            schema.SCHEMA_VERSION
        assert a.folder_unread() == {f: 2}
        plan = " ".join(r[3] for r in a._conn.execute(
            "EXPLAIN QUERY PLAN SELECT folder_id, count(*) FROM message WHERE "
            "instr(' ' || coalesce(flags, '') || ' ', ?) = 0 GROUP BY folder_id",
            (" \\Seen ",)))
        assert "COVERING INDEX message_folder_flags" in plan, plan


def test_a_writer_waits_for_another_instead_of_failing(tmp_path):
    """A sync must sit out a long write of another connection (an import)."""
    import threading
    import time
    from cyletter.core.store.archive import sqlcipher
    path = tmp_path / "a.cyletter"
    with Archive.create(path, "pw") as a:
        f = a.add_folder(a.add_account("l", "local"), "F")
    importer = Archive.open(path, "pw")
    importer._conn.execute("BEGIN IMMEDIATE")           # holds the write lock
    impatient = Archive.open(path, "pw", wait=0.2)
    with pytest.raises(sqlcipher.OperationalError, match="locked"):
        impatient.add_message(f, b"Subject: x\r\n\r\nx")
    impatient.close()

    done = {}

    def sync():                         # its own thread and connection
        with Archive.open(path, "pw", wait=10) as patient:
            mid = patient.add_message(f, b"Subject: x\r\n\r\nx")
            done["raw"] = patient.raw_message(mid)
    t = threading.Thread(target=sync)
    t.start()
    time.sleep(0.6)                     # it is waiting for the lock now
    assert not done
    importer._conn.execute("COMMIT")
    t.join(10)
    assert done == {"raw": b"Subject: x\r\n\r\nx"}
    importer.close()
