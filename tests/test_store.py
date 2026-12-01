# SPDX-License-Identifier: GPL-3.0-or-later
import pytest

from espedy.core.store import Archive, ArchiveExists, WrongPassphrase, kdf

MAIL = (b"From: Ada <ada@example.org>\r\nTo: bob@example.org\r\n"
        b"Subject: Hello wumpus\r\nDate: Sat, 17 Oct 2026 10:00:00 +0000\r\n"
        b"Message-ID: <1@example.org>\r\nContent-Type: text/plain\r\n\r\n"
        b"The quick brown fox jumps over the lazy dog.\r\n")


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


@pytest.fixture
def arch(tmp_path):
    a = Archive.create(tmp_path / "t.espedy", "pw", name="t")
    yield a
    a.close()


def _populate(a):
    acc = a.add_account("local", "local")
    fol = a.add_folder(acc, "Inbox")
    return fol, a.add_message(fol, MAIL, uid=None)


def test_roundtrip_and_ciphertext(tmp_path):
    p = tmp_path / "a.espedy"
    with Archive.create(p, "pw") as a:
        fol, mid = _populate(a)
    blob = p.read_bytes()
    assert b"SQLite format" not in blob and b"wumpus" not in blob
    with Archive.open(p, "pw") as a:
        assert a.raw_message(mid) == MAIL
        assert a.list_messages(fol)[0][3] == "Hello wumpus"
        assert a.meta("role") == "profile"


def test_wrong_passphrase(tmp_path):
    p = tmp_path / "a.espedy"
    Archive.create(p, "pw").close()
    with pytest.raises(WrongPassphrase):
        Archive.open(p, "nope")


def test_create_refuses_existing(tmp_path):
    p = tmp_path / "a.espedy"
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
    p = tmp_path / "a.espedy"
    a = Archive.create(p, "old")
    _, mid = _populate(a)
    a.change_passphrase("new")
    a.close()
    with pytest.raises(WrongPassphrase):
        Archive.open(p, "old")
    with Archive.open(p, "new") as a:
        assert a.raw_message(mid) == MAIL


def test_user_archive_role(tmp_path):
    with Archive.create(tmp_path / "u.espedy", "x", name="Trip", role="user") as a:
        assert (a.meta("role"), a.meta("name")) == ("user", "Trip")


def test_compression_is_lossless_and_only_when_it_helps(tmp_path):
    import os
    big = b"Subject: big\r\n\r\n" + b"compressible text " * 5000
    noise = b"Subject: noise\r\n\r\n" + os.urandom(4000)
    tiny = b"Subject: t\r\n\r\nx"
    with Archive.create(tmp_path / "c.espedy", "pw") as a:
        acc = a.add_account("l", "local")
        f = a.add_folder(acc, "F")
        ids = [a.add_message(f, m) for m in (big, noise, tiny)]
        codecs = [r[0] for r in a._conn.execute(
            "SELECT raw_codec FROM message ORDER BY id")]
        assert codecs == ["zlib", "none", "none"]
        stored = a._conn.execute("SELECT length(raw) FROM message WHERE id = ?",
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


def test_version_1_archive_is_upgraded_and_newer_refused(tmp_path):
    from espedy.core.store import ArchiveError, schema
    path = tmp_path / "old.espedy"
    a = Archive.create(path, "pw")
    acc = a.add_account("home", "imap")
    # turn it into what espedy 1 wrote: no send_after, no fetch_floor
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
    from espedy.core.store import schema
    path = tmp_path / "old.espedy"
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
