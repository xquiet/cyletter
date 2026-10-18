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
