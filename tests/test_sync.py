# SPDX-License-Identifier: GPL-3.0-or-later
import asyncio

import pytest

from cyletter.core.imap import ImapClient
from cyletter.core.store import Archive, kdf
from cyletter.core.sync import fetch_older, sync_account, sync_folder
from tests.fakeimap import FakeImapServer


def mail(n, subject=None):
    return (b"From: s@x.org\r\nTo: me@x.org\r\nSubject: %s\r\n"
            b"Date: Sat, 17 Oct 2026 10:00:0%d +0000\r\n"
            b"Message-ID: <%d@x.org>\r\n\r\nbody %d\r\n"
            % ((subject or "msg %d" % n).encode(), n % 10, n, n))


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


MODES = {"qresync": (), "condstore": ("QRESYNC",), "plain": ("QRESYNC", "CONDSTORE")}


def scenario(fn):
    """Run *fn(srv, arch, account, connect)* once per server capability mode."""
    @pytest.mark.parametrize("mode", list(MODES))
    def test(tmp_path, mode):
        async def main():
            srv = await FakeImapServer(hide=MODES[mode]).start()
            arch = Archive.create(tmp_path / "a.cyletter", "pw")
            acc = arch.add_account("srv", "imap")

            async def connect():
                c = ImapClient("127.0.0.1", srv.port, security="none",
                               allow_insecure=True, timeout=5)
                await c.connect()
                await c.login("ada", "secret")
                return c
            try:
                await fn(srv, arch, acc, connect)
            finally:
                arch.close()
                await srv.stop()
        asyncio.run(asyncio.wait_for(main(), 30))
    test.__name__ = fn.__name__
    return test


def subjects(arch, fid):
    return [r[3] for r in arch.list_messages(fid)]


@scenario
async def test_initial_then_incremental(srv, arch, acc, connect):
    for n in range(1, 6):
        srv.deliver("INBOX", mail(n), flags=["\\Seen"] if n == 1 else [])
    c = await connect()
    res = (await sync_account(arch, acc, c, batch=2))["INBOX"]
    assert (res.added, res.removed, res.flags_changed) == (5, 0, 0)
    fid = arch.folder_by_remote(acc, "INBOX")
    assert subjects(arch, fid) == ["msg %d" % n for n in range(1, 6)]
    assert arch.local_messages(fid)[1][0] == "\\Seen"
    await c.close()

    # server-side changes while disconnected
    box = srv.boxes["INBOX"]
    box.msgs[1].flags.add("\\Flagged")
    box.modseq += 1
    box.msgs[1].modseq = box.modseq
    gone = box.msgs.pop(2)
    box.modseq += 1
    box.expunged.append((gone.uid, box.modseq))
    srv.deliver("INBOX", mail(6))

    c = await connect()
    res = (await sync_account(arch, acc, c))["INBOX"]
    assert (res.added, res.removed, res.flags_changed) == (1, 1, 1)
    assert subjects(arch, fid) == ["msg 1", "msg 2", "msg 4", "msg 5", "msg 6"]
    assert arch.local_messages(fid)[2][0] == "\\Flagged"

    again = (await sync_account(arch, acc, c))["INBOX"]      # idempotent
    assert (again.added, again.removed, again.flags_changed) == (0, 0, 0)
    await c.close()


@scenario
async def test_uidvalidity_reset_redownloads(srv, arch, acc, connect):
    for n in (1, 2):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    await sync_account(arch, acc, c)
    fid = arch.folder_by_remote(acc, "INBOX")
    await c.close()

    box = srv.boxes["INBOX"]
    box.uidvalidity = 2000
    box.msgs.clear()
    box.expunged.clear()
    box.uidnext = 1
    for n in (7, 8, 9):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    res = (await sync_account(arch, acc, c))["INBOX"]
    assert res.reset and res.added == 3
    assert subjects(arch, fid) == ["msg 7", "msg 8", "msg 9"]
    assert arch.folder_sync_state(fid)[0] == 2000
    await c.close()


@scenario
async def test_folder_tree_special_use_and_noselect(srv, arch, acc, connect):
    srv.box("Work/Projects")
    srv.box("Sent")
    srv.attrs["Sent"] = "\\HasNoChildren \\Sent"
    srv.box("Work")
    srv.attrs["Work"] = "\\Noselect \\HasChildren"
    srv.deliver("Work/Projects", mail(1))
    c = await connect()
    out = await sync_account(arch, acc, c)
    assert set(out) == {"INBOX", "Sent", "Work/Projects"}
    tree = {r[2]: (r[1], r[3]) for r in arch.folders(acc)}
    assert tree["Sent"][1] == "sent" and tree["INBOX"][1] == "inbox"
    work = arch.folder_child(acc, None, "Work")
    assert tree["Projects"][0] == work
    await c.close()


@scenario
async def test_interrupted_sync_recovers(srv, arch, acc, connect):
    for n in range(1, 5):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    fid = None
    for info in await c.list_folders():
        from cyletter.core.sync.engine import _ensure_folder
        fid = _ensure_folder(arch, acc, info)
    calls = {"n": 0}
    real = c.uid_fetch

    async def flaky(*a, **kw):
        if "BODY.PEEK[]" in a[1]:
            calls["n"] += 1
            if calls["n"] == 2:
                raise ConnectionError("link dropped")
        return await real(*a, **kw)
    c.uid_fetch = flaky
    with pytest.raises(ConnectionError):
        await sync_folder(arch, fid, c, "INBOX", batch=2)
    assert len(arch.local_messages(fid)) == 2          # first batch kept
    assert arch.folder_sync_state(fid)[0] is None       # state not advanced
    await c.close()

    c = await connect()
    res = await sync_folder(arch, fid, c, "INBOX", batch=2)
    assert res.added == 2
    assert subjects(arch, fid) == ["msg %d" % n for n in range(1, 5)]
    await c.close()


@scenario
async def test_empty_mailbox_and_all_deleted(srv, arch, acc, connect):
    c = await connect()
    res = (await sync_account(arch, acc, c))["INBOX"]
    assert res.added == 0
    srv.deliver("INBOX", mail(1))
    await sync_account(arch, acc, c)
    fid = arch.folder_by_remote(acc, "INBOX")
    assert len(arch.list_messages(fid)) == 1
    box = srv.boxes["INBOX"]
    gone = box.msgs.pop()
    box.modseq += 1
    box.expunged.append((gone.uid, box.modseq))
    res = (await sync_account(arch, acc, c))["INBOX"]
    assert res.removed == 1 and arch.list_messages(fid) == []
    await c.close()


@scenario
async def test_first_sync_skips_flag_listing_passes(srv, arch, acc, connect):
    for n in range(1, 4):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    await sync_account(arch, acc, c, only={"INBOX"})
    first = [l for l in srv.log if "FETCH" in l or "SEARCH" in l]
    assert not any("1:* (FLAGS" in l for l in first), first      # no listing pass
    assert sum("BODY.PEEK[]" in l for l in first) == 1
    await c.close()


@scenario
async def test_first_sync_takes_newest_window_then_older_on_request(
        srv, arch, acc, connect):
    for n in range(1, 11):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    res = (await sync_account(arch, acc, c, window=4))["INBOX"]
    fid = arch.folder_by_remote(acc, "INBOX")
    assert res.added == 4
    assert sorted(arch.local_messages(fid)) == [7, 8, 9, 10]
    assert arch.folder_floor(fid) == 7
    await c.close()

    # later syncs keep the window: new mail comes in, older stays out
    srv.deliver("INBOX", mail(11))
    c = await connect()
    res = (await sync_account(arch, acc, c, window=4))["INBOX"]
    assert res.added == 1 and len(arch.list_messages(fid)) == 5
    assert arch.folder_floor(fid) == 7

    res = await fetch_older(arch, fid, c, "INBOX", count=4)
    assert res.added == 4 and arch.folder_floor(fid) == 3
    res = await fetch_older(arch, fid, c, "INBOX", count=4)
    assert res.added == 2 and arch.folder_floor(fid) is None   # all there
    assert sorted(arch.local_messages(fid)) == list(range(1, 12))
    res = await fetch_older(arch, fid, c, "INBOX", count=4)
    assert res.added == 0
    again = (await sync_account(arch, acc, c, window=4))["INBOX"]
    assert (again.added, again.removed, again.flags_changed) == (0, 0, 0)
    await c.close()


@scenario
async def test_floor_clears_when_older_mail_is_expunged(srv, arch, acc, connect):
    for n in range(1, 6):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    await sync_account(arch, acc, c, window=3)
    fid = arch.folder_by_remote(acc, "INBOX")
    assert arch.folder_floor(fid) == 3
    box = srv.boxes["INBOX"]
    for _ in range(2):
        gone = box.msgs.pop(0)
        box.modseq += 1
        box.expunged.append((gone.uid, box.modseq))
    res = await fetch_older(arch, fid, c, "INBOX")
    assert res.added == 0 and arch.folder_floor(fid) is None
    await c.close()


@scenario
async def test_interrupted_window_sync_keeps_the_floor(srv, arch, acc, connect):
    for n in range(1, 9):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    fid = None
    for info in await c.list_folders():
        from cyletter.core.sync.engine import _ensure_folder
        fid = _ensure_folder(arch, acc, info)
    real = c.uid_fetch
    calls = {"n": 0}

    async def flaky(*a, **kw):
        if "BODY.PEEK[]" in a[1]:
            calls["n"] += 1
            if calls["n"] == 2:
                raise ConnectionError("link dropped")
        return await real(*a, **kw)
    c.uid_fetch = flaky
    with pytest.raises(ConnectionError):
        await sync_folder(arch, fid, c, "INBOX", batch=2, window=4)
    await c.close()
    c = await connect()
    res = await sync_folder(arch, fid, c, "INBOX", batch=2, window=4)
    assert res.added == 2                     # the rest of the window only
    assert sorted(arch.local_messages(fid)) == [5, 6, 7, 8]
    await c.close()


@scenario
async def test_uidvalidity_change_makes_fetch_older_skip(srv, arch, acc, connect):
    for n in range(1, 6):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    await sync_account(arch, acc, c, window=2)
    fid = arch.folder_by_remote(acc, "INBOX")
    await c.close()
    srv.boxes["INBOX"].uidvalidity = 2000
    c = await connect()
    res = await fetch_older(arch, fid, c, "INBOX")
    assert res.skipped and res.added == 0 and arch.folder_floor(fid) == 4
    res = (await sync_account(arch, acc, c, window=2))["INBOX"]
    assert res.reset and res.added == 2 and arch.folder_floor(fid) == 4
    await c.close()


def drop_link_on_body_fetch(c, nth):
    """Make the *nth* body FETCH on client *c* fail like a dropped link."""
    real = c.uid_fetch
    calls = {"n": 0}

    async def flaky(*a, **kw):
        if "BODY.PEEK[]" in a[1]:
            calls["n"] += 1
            if calls["n"] == nth:
                raise ConnectionError("link dropped")
        return await real(*a, **kw)
    c.uid_fetch = flaky


@scenario
async def test_inbox_first_and_newest_mail_first(srv, arch, acc, connect):
    srv.box("Archive")
    srv.deliver("Archive", mail(99))
    srv.boxes = {"Archive": srv.boxes["Archive"], "INBOX": srv.boxes["INBOX"]}
    for n in range(1, 6):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    await sync_account(arch, acc, c, batch=2)
    selects = [l.split()[2] for l in srv.log if " SELECT " in l]
    assert selects[0] == '"INBOX"', selects
    bodies = [l.split()[3] for l in srv.log
              if "BODY.PEEK[]" in l and " SELECT " not in l]
    assert bodies[:3] == ["5,4", "3,2", "1"], bodies
    await c.close()


@scenario
async def test_interrupted_incremental_sync_fills_the_gaps(srv, arch, acc, connect):
    srv.deliver("INBOX", mail(1))
    c = await connect()
    await sync_account(arch, acc, c)
    fid = arch.folder_by_remote(acc, "INBOX")
    for n in range(2, 8):
        srv.deliver("INBOX", mail(n))
    drop_link_on_body_fetch(c, 2)
    with pytest.raises(ConnectionError):
        await sync_folder(arch, fid, c, "INBOX", batch=2)
    assert sorted(arch.local_messages(fid)) == [1, 6, 7]   # newest batch kept
    await c.close()
    c = await connect()
    res = await sync_folder(arch, fid, c, "INBOX", batch=2)
    assert res.added == 4
    assert sorted(arch.local_messages(fid)) == list(range(1, 8))
    await c.close()


@scenario
async def test_interrupted_fetch_older_fills_the_gap_first(srv, arch, acc, connect):
    for n in range(1, 11):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    await sync_account(arch, acc, c, window=2)
    fid = arch.folder_by_remote(acc, "INBOX")
    assert arch.folder_floor(fid) == 9
    drop_link_on_body_fetch(c, 2)
    with pytest.raises(ConnectionError):
        await fetch_older(arch, fid, c, "INBOX", count=4, batch=2)
    assert sorted(arch.local_messages(fid)) == [7, 8, 9, 10]
    assert arch.folder_floor(fid) == 5
    await c.close()
    c = await connect()
    res = await fetch_older(arch, fid, c, "INBOX", count=3)
    assert res.added == 3 and arch.folder_floor(fid) == 4   # 6, 5, then 4
    assert sorted(arch.local_messages(fid)) == list(range(4, 11))
    again = (await sync_account(arch, acc, c, window=2))["INBOX"]
    assert again.added == 0 and arch.folder_floor(fid) == 4
    await c.close()


@scenario
async def test_interrupted_fetch_older_all_keeps_a_floor(srv, arch, acc, connect):
    """Asking for everything must not clear the floor before it arrived."""
    for n in range(1, 11):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    await sync_account(arch, acc, c, window=2)
    fid = arch.folder_by_remote(acc, "INBOX")
    drop_link_on_body_fetch(c, 2)
    with pytest.raises(ConnectionError):
        await fetch_older(arch, fid, c, "INBOX", count=None, batch=2)
    assert sorted(arch.local_messages(fid)) == [7, 8, 9, 10]
    assert arch.folder_floor(fid) == 1          # older mail is still missing
    await c.close()
    c = await connect()
    # a full listing fills the hole in the sync itself, QRESYNC leaves it
    # to fetch_older; either way nothing stays missing
    again = (await sync_account(arch, acc, c, window=2))["INBOX"]
    res = await fetch_older(arch, fid, c, "INBOX", count=None)
    assert again.added + res.added == 6 and arch.folder_floor(fid) is None
    assert sorted(arch.local_messages(fid)) == list(range(1, 11))
    assert (await fetch_older(arch, fid, c, "INBOX")).added == 0
    await c.close()


@scenario
async def test_refused_folder_does_not_stop_the_others(srv, arch, acc, connect):
    for box in ("AAA", "ZZZ"):
        srv.box(box)
        srv.deliver(box, mail(1))
    srv.deliver("INBOX", mail(2))
    c = await connect()
    real = c.select

    async def select(mailbox, **kw):
        if mailbox == "AAA":
            from cyletter.core.imap import ImapCommandError
            raise ImapCommandError("NO", "permission denied")
        return await real(mailbox, **kw)
    c.select = select
    report = await sync_account(arch, acc, c)
    assert report["AAA"].skipped and "permission denied" in report["AAA"].error
    assert report["ZZZ"].added == 1 and report["INBOX"].added == 1
    assert arch.folder_sync_state(arch.folder_by_remote(acc, "AAA")) == (None, None)
    c.select = real                         # allowed again: synced like new
    assert (await sync_account(arch, acc, c))["AAA"].added == 1
    await c.close()


@scenario
async def test_lost_link_still_stops_the_account(srv, arch, acc, connect):
    srv.box("AAA")
    c = await connect()

    async def select(mailbox, **kw):
        raise ConnectionError("link dropped")
    c.select = select
    with pytest.raises(ConnectionError):
        await sync_account(arch, acc, c)
    await c.close()


@scenario
async def test_special_use_follows_the_server(srv, arch, acc, connect):
    """A folder that becomes the Trash later is used as Trash."""
    srv.box("Bin")
    c = await connect()
    await sync_account(arch, acc, c)
    fid = arch.folder_by_remote(acc, "Bin")
    assert arch.special_folder(acc, "trash") is None
    srv.attrs["Bin"] = "\\HasNoChildren \\Trash"
    await sync_account(arch, acc, c)
    assert arch.special_folder(acc, "trash") == fid
    del srv.attrs["Bin"]
    await sync_account(arch, acc, c)
    assert arch.special_folder(acc, "trash") is None
    await c.close()


def test_malformed_numbers_are_protocol_errors():
    from cyletter.core.imap import ProtocolError
    from cyletter.core.sync import engine
    assert engine._modseq({"MODSEQ": ["12"]}) == 12 and engine._modseq({}) is None
    for bad in (["abc"], [None], [["1"]]):
        with pytest.raises(ProtocolError):
            engine._modseq({"MODSEQ": bad})
    with pytest.raises(ProtocolError):
        engine._number(None, "UID")             # a QRESYNC FETCH without UID


@scenario
async def test_listing_is_bounded_by_the_floor_and_never_the_whole_folder(
        srv, arch, acc, connect):
    """One SEARCH reply line for a whole big folder is over the client's line
    cap; a folder synced from a floor only asks for what is above it."""
    for n in range(1, 31):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    await sync_account(arch, acc, c, window=5, only={"INBOX"})
    fid = arch.folder_by_remote(acc, "INBOX")
    assert sorted(arch.local_messages(fid)) == [26, 27, 28, 29, 30]
    assert arch.folder_floor(fid) == 26
    srv.deliver("INBOX", mail(31))
    del srv.log[:]
    again = (await sync_account(arch, acc, c, window=5, only={"INBOX"}))["INBOX"]
    assert again.added == 1 and arch.folder_floor(fid) == 26
    searches = [l for l in srv.log if "SEARCH" in l]
    assert not any(l.rstrip().endswith("SEARCH ALL") for l in srv.log), searches
    assert all("26:*" in l for l in searches), searches
    await c.close()


@scenario
async def test_big_folder_lists_uids_with_fetch(srv, arch, acc, connect, monkeypatch=None):
    from cyletter.core.sync import engine
    old, engine.SEARCH_MAX = engine.SEARCH_MAX, 3
    try:
        for n in range(1, 11):
            srv.deliver("INBOX", mail(n))
        c = await connect()
        await sync_account(arch, acc, c, window=4, only={"INBOX"})
        fid = arch.folder_by_remote(acc, "INBOX")
        assert arch.folder_floor(fid) == 7
        srv.deliver("INBOX", mail(11))
        box = srv.boxes["INBOX"]
        gone = box.msgs.pop(7)                          # UID 8
        box.modseq += 1
        box.expunged.append((gone.uid, box.modseq))
        del srv.log[:]
        res = (await sync_account(arch, acc, c, window=4, only={"INBOX"}))["INBOX"]
        assert (res.added, res.removed) == (1, 1)
        assert sorted(arch.local_messages(fid)) == [7, 9, 10, 11]
        assert not any("UID SEARCH UID" in l for l in srv.log)
        res = await fetch_older(arch, fid, c, "INBOX", count=None)
        assert res.added == 6 and arch.folder_floor(fid) is None
        await c.close()
    finally:
        engine.SEARCH_MAX = old


@scenario
async def test_unchanged_folder_costs_few_commands(srv, arch, acc, connect):
    for box in ("A", "B"):
        srv.box(box)
        srv.deliver(box, mail(1))
    srv.deliver("INBOX", mail(2))
    c = await connect()
    await sync_account(arch, acc, c)
    del srv.log[:]
    await sync_account(arch, acc, c)
    assert sum(" ENABLE " in l for l in srv.log) == 0       # once per connection
    if "QRESYNC" in c.enabled:
        # SELECT says what changed and UIDNEXT that nothing is new
        assert not any("FETCH" in l or "SEARCH" in l for l in srv.log), srv.log
    await c.close()


@scenario
async def test_uidvalidity_reset_forgets_the_stored_floor(srv, arch, acc, connect):
    for n in range(1, 11):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    await sync_account(arch, acc, c, window=3)
    fid = arch.folder_by_remote(acc, "INBOX")
    assert arch.folder_floor(fid) == 8
    box = srv.boxes["INBOX"]
    box.uidvalidity += 1                    # recreated with two messages
    del box.msgs[2:]
    res = (await sync_account(arch, acc, c, window=3))["INBOX"]
    assert res.reset and sorted(arch.local_messages(fid)) == [1, 2]
    assert arch.folder_floor(fid) is None   # not the 8 of the old mailbox
    await c.close()


def paths_of(arch, acc):
    return {path: count for _fid, path, _su, count in arch.folder_paths(acc)}


@scenario
async def test_folder_gone_on_the_server_goes_away_here(srv, arch, acc, connect):
    for box in ("Old", "Keep", "Work/Projects", "Work/Notes"):
        srv.deliver(box, mail(1))
    srv.deliver("INBOX", mail(2))
    c = await connect()
    await sync_account(arch, acc, c)
    assert paths_of(arch, acc) == {"INBOX": 1, "Keep": 1, "Old": 1, "Work": 0,
                                   "Work/Notes": 1, "Work/Projects": 1}
    # deleted on the server, and one renamed
    del srv.boxes["Old"]
    del srv.boxes["Work/Notes"]
    srv.deliver("Work/Memos", mail(3))
    report = await sync_account(arch, acc, c)
    assert sorted(report.pruned) == ["Old", "Work/Notes"]
    assert paths_of(arch, acc) == {"INBOX": 1, "Keep": 1, "Work": 0,
                                   "Work/Memos": 1, "Work/Projects": 1}
    # nothing else was touched, and a run with nothing gone removes nothing
    again = await sync_account(arch, acc, c)
    assert again.pruned == [] and again["Keep"].added == 0
    # the last folder below a parent: the parent goes with it
    del srv.boxes["Work/Projects"]
    del srv.boxes["Work/Memos"]
    await sync_account(arch, acc, c)
    assert paths_of(arch, acc) == {"INBOX": 1, "Keep": 1}
    await c.close()


@scenario
async def test_parent_folder_gone_keeps_its_children(srv, arch, acc, connect):
    srv.deliver("Work", mail(1))
    srv.deliver("Work/Projects", mail(2))
    c = await connect()
    await sync_account(arch, acc, c)
    del srv.boxes["Work"]               # the mailbox, not what is below it
    report = await sync_account(arch, acc, c)
    assert report.pruned == ["Work"]
    assert paths_of(arch, acc) == {"INBOX": 0, "Work": 0, "Work/Projects": 1}
    work = arch.folder_child(acc, None, "Work")
    assert arch.folder_info(work)["remote_name"] is None    # a plain node now
    await c.close()


@scenario
async def test_unsent_draft_survives_its_folder_going_away(srv, arch, acc, connect):
    from cyletter.core.sync import actions
    srv.box("Drafts")
    srv.attrs["Drafts"] = "\\HasNoChildren \\Drafts"
    srv.deliver("Drafts", mail(1))
    c = await connect()
    await sync_account(arch, acc, c)
    mid = actions.save_draft(arch, acc, b"Subject: wip\r\n\r\nhalf written")
    del srv.boxes["Drafts"]
    report = await sync_account(arch, acc, c)       # the upload is refused
    assert report.pruned == ["Drafts"]
    drafts = arch.folder_by_remote(acc, "Drafts")
    assert drafts is not None                       # kept for what it holds
    assert [r[0] for r in arch.list_messages(drafts)] == [mid]
    assert arch.raw_message(mid) == b"Subject: wip\r\n\r\nhalf written"
    await c.close()


@scenario
async def test_a_listing_without_any_known_folder_removes_nothing(
        srv, arch, acc, connect):
    """Another server, or a broken reply: not a mailbox emptied in one go."""
    srv.deliver("INBOX", mail(1))
    srv.deliver("Keep", mail(2))
    c = await connect()
    await sync_account(arch, acc, c)
    saved = dict(srv.boxes)
    srv.boxes.clear()
    srv.deliver("Somewhere else", mail(3))
    report = await sync_account(arch, acc, c)
    assert report.pruned == []
    assert {"INBOX": 1, "Keep": 1}.items() <= paths_of(arch, acc).items()
    # a quick sync and a sync of chosen folders never prune either
    srv.boxes.clear()
    srv.boxes.update(saved)
    del srv.boxes["Keep"]
    assert (await sync_account(arch, acc, c, changed_only=True)).pruned == []
    assert (await sync_account(arch, acc, c, only={"INBOX"})).pruned == []
    assert "Keep" in paths_of(arch, acc)
    # (the folder that foreign listing brought is gone again as well)
    assert sorted((await sync_account(arch, acc, c)).pruned) == \
        ["Keep", "Somewhere else"]
    assert paths_of(arch, acc) == {"INBOX": 1}
    await c.close()


@scenario
async def test_pull_does_not_undo_what_the_user_did_during_the_sync(
        srv, arch, acc, connect):
    """The window stays usable while a sync runs: a change queued after the
    push must survive the pull of that same sync."""
    from cyletter.core.sync import actions
    for n in (1, 2, 3):
        srv.deliver("INBOX", mail(n))
    c = await connect()
    await sync_account(arch, acc, c)
    fid = arch.folder_by_remote(acc, "INBOX")
    by_uid = {r[1]: r[0] for r in arch.list_messages(fid)}
    box = srv.boxes["INBOX"]

    def server_sets(uid, *flags):       # another client, meanwhile
        m = [m for m in box.msgs if m.uid == uid][0]
        box.modseq += 1
        m.flags, m.modseq = set(flags), box.modseq
    server_sets(1, "\\Flagged")
    server_sets(2, "\\Flagged")
    # after the push of the running sync: read #1, delete #3
    actions.mark_read(arch, by_uid[1])
    assert actions.delete_message(arch, by_uid[3]) == "deleted"
    res = await sync_folder(arch, fid, c, "INBOX")      # the pull alone
    flags = {r[1]: r[5] for r in arch.list_messages(fid)}
    assert "\\Seen" in flags[1]                   # not un-read again
    assert flags[2] == "\\Flagged"                # others follow the server
    assert 3 not in flags and res.added == 0        # not downloaded again
    assert len(arch.pending_ops(acc)) == 2
    # the next sync pushes both and then agrees with the server on everything
    await sync_account(arch, acc, c)
    flags = {r[1]: sorted(r[5].split()) for r in arch.list_messages(fid)}
    assert flags == {1: ["\\Flagged", "\\Seen"], 2: ["\\Flagged"]}
    assert {m.uid: sorted(m.flags) for m in box.msgs} == \
        {1: ["\\Flagged", "\\Seen"], 2: ["\\Flagged"]}
    assert arch.pending_ops(acc) == []
    again = (await sync_account(arch, acc, c))["INBOX"]
    assert (again.added, again.removed, again.flags_changed) == (0, 0, 0)
    await c.close()
