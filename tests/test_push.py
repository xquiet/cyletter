# SPDX-License-Identifier: GPL-3.0-or-later
import asyncio

import pytest

from cyletter.core.store import Archive, kdf
from cyletter.core.sync import ActionError, actions, push_ops, sync_account
from tests.test_sync import mail, scenario, subjects


def server_flags(srv, box, n=0):
    return sorted(srv.boxes[box].msgs[n].flags)


async def seed(srv, arch, acc, connect, boxes=("INBOX",), n=2):
    for b in boxes:
        srv.box(b)
    srv.attrs["Trash"] = "\\HasNoChildren \\Trash"
    for i in range(1, n + 1):
        srv.deliver("INBOX", mail(i))
    c = await connect()
    await sync_account(arch, acc, c)
    return c


def mid_of(arch, acc, folder, n=0):
    fid = arch.folder_by_remote(acc, folder)
    return fid, arch.list_messages(fid)[n][0]


@scenario
async def test_mark_read_is_optimistic_then_pushed(srv, arch, acc, connect):
    c = await seed(srv, arch, acc, connect)
    fid, mid = mid_of(arch, acc, "INBOX", 0)
    actions.mark_read(arch, mid)
    assert "\\Seen" in arch.message_location(mid)[2]          # local at once
    assert len(arch.pending_ops(acc)) == 1
    assert "\\Seen" not in server_flags(srv, "INBOX")          # server not yet
    report = await sync_account(arch, acc, c)
    assert report.push.done == 1 and arch.pending_ops(acc) == []
    assert "\\Seen" in server_flags(srv, "INBOX")
    assert "\\Seen" in arch.message_location(mid)[2]
    again = await sync_account(arch, acc, c)
    assert again.push.done == 0
    await c.close()


@scenario
async def test_toggle_twice_replays_in_order(srv, arch, acc, connect):
    c = await seed(srv, arch, acc, connect)
    _, mid = mid_of(arch, acc, "INBOX", 0)
    actions.mark_read(arch, mid)
    actions.mark_read(arch, mid, read=False)
    actions.mark_flagged(arch, mid)
    assert [o[2] for o in arch.pending_ops(acc)] == ["flags"] * 3
    await sync_account(arch, acc, c)
    assert server_flags(srv, "INBOX") == ["\\Flagged"]
    await c.close()


@scenario
async def test_noop_change_queues_nothing(srv, arch, acc, connect):
    c = await seed(srv, arch, acc, connect)
    _, mid = mid_of(arch, acc, "INBOX", 0)
    actions.mark_read(arch, mid, read=False)       # already unread
    assert arch.pending_ops(acc) == []
    await c.close()


@scenario
async def test_delete_goes_to_trash_then_permanent(srv, arch, acc, connect):
    c = await seed(srv, arch, acc, connect, boxes=("INBOX", "Trash"))
    await sync_account(arch, acc, c)               # pick up Trash folder
    inbox, mid = mid_of(arch, acc, "INBOX", 0)
    assert actions.delete_message(arch, mid) == "trashed"
    assert subjects(arch, inbox) == ["msg 2"]       # gone locally at once
    await sync_account(arch, acc, c)
    assert len(srv.boxes["INBOX"].msgs) == 1 and len(srv.boxes["Trash"].msgs) == 1
    trash = arch.folder_by_remote(acc, "Trash")
    assert subjects(arch, trash) == ["msg 1"]
    tmid = arch.list_messages(trash)[0][0]
    assert actions.delete_message(arch, tmid) == "deleted"
    await sync_account(arch, acc, c)
    assert srv.boxes["Trash"].msgs == [] and arch.list_messages(trash) == []
    await c.close()


@scenario
async def test_move_between_folders(srv, arch, acc, connect):
    c = await seed(srv, arch, acc, connect, boxes=("INBOX", "Archive"))
    await sync_account(arch, acc, c)
    _, mid = mid_of(arch, acc, "INBOX", 1)
    actions.move_message(arch, mid, arch.folder_by_remote(acc, "Archive"))
    await sync_account(arch, acc, c)
    assert [m.uid for m in srv.boxes["INBOX"].msgs] == [1]
    assert len(srv.boxes["Archive"].msgs) == 1
    assert subjects(arch, arch.folder_by_remote(acc, "Archive")) == ["msg 2"]
    await c.close()



@scenario
async def test_copy_between_folders(srv, arch, acc, connect):
    c = await seed(srv, arch, acc, connect, boxes=("INBOX", "Archive"))
    _, mid = mid_of(arch, acc, "INBOX", 1)
    archive_id = arch.folder_by_remote(acc, "Archive")
    assert actions.copy_message(arch, mid, archive_id) == "queued"
    assert subjects(arch, archive_id) == []      # arrives with the server's UID
    report = await sync_account(arch, acc, c)
    assert report.push.done == 1 and not report.push.dropped, report.push
    assert [m.uid for m in srv.boxes["INBOX"].msgs] == [1, 2]
    assert len(srv.boxes["Archive"].msgs) == 1
    assert subjects(arch, archive_id) == ["msg 2"]
    assert len(arch.list_messages(arch.folder_by_remote(acc, "INBOX"))) == 2
    with pytest.raises(ActionError):
        actions.copy_message(arch, mid, arch.folder_by_remote(acc, "INBOX"))
    await c.close()

@scenario
async def test_folder_names_go_back_as_the_server_listed_them(
        srv, arch, acc, connect):
    # modified UTF-7 on the wire; "R&D" is what sloppy servers send for "R&-D"
    names = ("Entrata &- Uscita", "Posta inviata &AOg-", "R&D")
    c = await seed(srv, arch, acc, connect, boxes=("INBOX",) + names, n=3)
    for n, name in enumerate(names):
        assert arch.folder_by_remote(acc, name) is not None
        _, mid = mid_of(arch, acc, "INBOX", 0)
        actions.move_message(arch, mid, arch.folder_by_remote(acc, name))
        report = await sync_account(arch, acc, c)
        assert report.push.done == 1 and not report.push.dropped, report.push
        assert len(srv.boxes[name].msgs) == 1
        _, mid = mid_of(arch, acc, name, 0)
        actions.mark_flagged(arch, mid, True)
        report = await sync_account(arch, acc, c)
        assert report.push.done == 1 and not report.push.dropped, report.push
        assert "\\Flagged" in server_flags(srv, name)
    await c.close()

@scenario
async def test_stale_uidvalidity_op_is_dropped(srv, arch, acc, connect):
    c = await seed(srv, arch, acc, connect)
    _, mid = mid_of(arch, acc, "INBOX", 0)
    actions.mark_read(arch, mid)
    box = srv.boxes["INBOX"]
    box.uidvalidity += 1            # mailbox recreated on the server
    report = await sync_account(arch, acc, c)
    assert report.push.done == 0 and "UIDVALIDITY" in report.push.dropped[0][1]
    assert "\\Seen" not in server_flags(srv, "INBOX")
    assert arch.pending_ops(acc) == []
    await c.close()


@scenario
async def test_server_side_expunged_message_drops_op_cleanly(srv, arch, acc, connect):
    c = await seed(srv, arch, acc, connect)
    _, mid = mid_of(arch, acc, "INBOX", 0)
    actions.mark_read(arch, mid)
    box = srv.boxes["INBOX"]
    gone = box.msgs.pop(0)
    box.modseq += 1
    box.expunged.append((gone.uid, box.modseq))
    report = await sync_account(arch, acc, c)       # must not raise
    assert arch.pending_ops(acc) == []
    assert subjects(arch, arch.folder_by_remote(acc, "INBOX")) == ["msg 2"]
    await c.close()


@scenario
async def test_connection_loss_keeps_queue(srv, arch, acc, connect):
    c = await seed(srv, arch, acc, connect)
    for n in (0, 1):
        _, mid = mid_of(arch, acc, "INBOX", n)
        actions.mark_read(arch, mid)
    real = c.uid_store
    calls = []

    async def flaky(*a, **kw):
        calls.append(a)
        if len(calls) == 2:
            raise ConnectionError("dropped")
        return await real(*a, **kw)
    c.uid_store = flaky
    with pytest.raises(ConnectionError):
        await push_ops(arch, acc, c)
    assert len(arch.pending_ops(acc)) == 1          # only the unsent one remains
    await c.close()
    c = await connect()
    report = await sync_account(arch, acc, c)
    assert report.push.done == 1 and arch.pending_ops(acc) == []
    assert server_flags(srv, "INBOX", 0) == ["\\Seen"] == server_flags(srv, "INBOX", 1)
    await c.close()


@scenario
async def test_garbled_reply_keeps_queue(srv, arch, acc, connect):
    """A reply that makes no sense says nothing about the op: only NO/BAD
    drops it."""
    from cyletter.core.imap import ProtocolError
    c = await seed(srv, arch, acc, connect)
    for n in (0, 1):
        _, mid = mid_of(arch, acc, "INBOX", n)
        actions.mark_read(arch, mid)

    async def garbled(*a, **kw):
        raise ProtocolError("unexpected response")
    c.uid_store = garbled
    with pytest.raises(ProtocolError):
        await push_ops(arch, acc, c)
    assert len(arch.pending_ops(acc)) == 2
    await c.close()
    c = await connect()
    report = await sync_account(arch, acc, c)
    assert report.push.done == 2 and arch.pending_ops(acc) == []
    assert server_flags(srv, "INBOX", 0) == ["\\Seen"] == server_flags(srv, "INBOX", 1)
    await c.close()


@scenario
async def test_refused_move_comes_back_with_the_pull(srv, arch, acc, connect):
    from cyletter.core.imap import ImapCommandError
    c = await seed(srv, arch, acc, connect, boxes=("Keep",), n=3)
    fid, mid = mid_of(arch, acc, "INBOX", 0)
    actions.move_message(arch, mid, arch.folder_by_remote(acc, "Keep"))
    assert len(arch.local_messages(fid)) == 2

    async def refuse(*a, **kw):
        raise ImapCommandError("NO", "[TRYCREATE] no such mailbox")
    c.uid_move = refuse
    report = await sync_account(arch, acc, c)
    assert report.push.done == 0 and len(report.push.dropped) == 1
    assert arch.pending_ops(acc) == []
    assert sorted(arch.local_messages(fid)) == [1, 2, 3]
    assert arch.folder_sync_state(fid)[0] is not None
    again = (await sync_account(arch, acc, c))["INBOX"]
    assert again.added == 0 and sorted(arch.local_messages(fid)) == [1, 2, 3]
    await c.close()


@scenario
async def test_refused_flag_change_is_undone_by_the_pull(srv, arch, acc, connect):
    from cyletter.core.imap import ImapCommandError
    c = await seed(srv, arch, acc, connect)
    fid, mid = mid_of(arch, acc, "INBOX", 0)
    actions.mark_read(arch, mid)
    assert "\\Seen" in arch.message_location(mid)[2]

    async def refuse(*a, **kw):
        raise ImapCommandError("NO", "read-only mailbox")
    c.uid_store = refuse
    report = await sync_account(arch, acc, c)
    assert len(report.push.dropped) == 1 and report["INBOX"].flags_changed == 1
    assert "\\Seen" not in (arch.message_location(mid)[2] or "")
    await c.close()


@pytest.mark.parametrize("hide,kind", [(("UIDPLUS",), "delete"),
                                       (("UIDPLUS", "MOVE"), "move")])
def test_no_uidplus_drops_the_op_before_sending(tmp_path, monkeypatch, hide, kind):
    """Never COPY and STORE \\Deleted when the expunge cannot follow."""
    from cyletter.core.imap import ImapClient
    from tests.fakeimap import FakeImapServer
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))

    async def main():
        srv = await FakeImapServer(hide=hide).start()
        srv.box("Keep")
        srv.deliver("INBOX", mail(1))
        srv.deliver("INBOX", mail(2))
        arch = Archive.create(tmp_path / "a.cyletter", "pw")
        acc = arch.add_account("srv", "imap")
        c = ImapClient("127.0.0.1", srv.port, security="none",
                       allow_insecure=True, timeout=5)
        await c.connect()
        await c.login("ada", "secret")
        await sync_account(arch, acc, c)
        fid, mid = mid_of(arch, acc, "INBOX", 0)
        if kind == "delete":
            assert actions.delete_message(arch, mid) == "deleted"
        else:
            actions.move_message(arch, mid, arch.folder_by_remote(acc, "Keep"))
        del srv.log[:]
        report = await sync_account(arch, acc, c)
        assert report.push.dropped == [(kind, "server lacks UIDPLUS")]
        assert not any("UID STORE" in l or "UID COPY" in l for l in srv.log)
        assert arch.pending_ops(acc) == []
        assert len(srv.boxes["INBOX"].msgs) == 2 and not srv.boxes["Keep"].msgs
        assert sorted(arch.local_messages(fid)) == [1, 2]
        await c.close()
        arch.close()
        await srv.stop()
    asyncio.run(asyncio.wait_for(main(), 20))


@scenario
async def test_quick_sync_pulls_only_what_the_changes_touch(srv, arch, acc, connect):
    from cyletter.core.sync.engine import touched_folders
    c = await seed(srv, arch, acc, connect, boxes=("Keep", "Other"), n=2)
    fid, mid = mid_of(arch, acc, "INBOX", 0)
    keep = arch.folder_by_remote(acc, "Keep")
    actions.move_message(arch, mid, keep)
    assert touched_folders(arch, acc) == {"INBOX", "Keep"}
    srv.deliver("Other", mail(7))
    report = await sync_account(arch, acc, c, changed_only=True)
    assert report.push.done == 1
    assert set(report) == {"INBOX", "Keep"}             # not Other, not Trash
    assert report["Keep"].added == 1                    # the moved mail is back
    assert arch.local_messages(arch.folder_by_remote(acc, "Other")) == {}
    # nothing queued: just the inbox
    srv.deliver("INBOX", mail(8))
    report = await sync_account(arch, acc, c, changed_only=True)
    assert set(report) == {"INBOX"} and report["INBOX"].added == 1
    full = await sync_account(arch, acc, c)
    assert full["Other"].added == 1
    await c.close()


def test_local_only_account_never_queues(tmp_path, monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))
    with Archive.create(tmp_path / "l.cyletter", "pw") as a:
        acc = a.add_account("Local", "local")
        f1, f2 = a.add_folder(acc, "A"), a.add_folder(acc, "B")
        mid = a.add_message(f1, mail(1))
        actions.mark_read(a, mid)
        actions.move_message(a, mid, f2)
        assert a.pending_ops() == [] and "\\Seen" in a.message_location(mid)[2]
        assert a.message_location(mid)[0] == f2
        assert actions.copy_message(a, mid, f1) == "copied"
        assert a.pending_ops() == []
        (copy,) = a.list_messages(f1)
        assert a.raw_message(copy[0]) == a.raw_message(mid)
        assert "\\Seen" in a.message_location(copy[0])[2]
        assert actions.delete_message(a, mid) == "deleted-local"
        with pytest.raises(ActionError):
            actions.mark_read(a, 999)


def test_cross_kind_move_refused(tmp_path, monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))
    with Archive.create(tmp_path / "x.cyletter", "pw") as a:
        loc = a.add_account("Local", "local")
        imap = a.add_account("srv", "imap")
        lf = a.add_folder(loc, "L")
        rf = a.add_folder(imap, "INBOX", remote_name="INBOX")
        mid = a.add_message(lf, mail(1))
        with pytest.raises(ActionError):
            actions.move_message(a, mid, rf)
        with pytest.raises(ActionError):
            actions.copy_message(a, mid, rf)


@pytest.mark.parametrize("mode", ["no-uidplus"])
def test_unsafe_expunge_refused_without_uidplus(tmp_path, mode):
    from cyletter.core.imap import ImapClient, ImapError
    from tests.fakeimap import FakeImapServer

    async def main():
        srv = await FakeImapServer(hide=("UIDPLUS",)).start()
        srv.deliver("INBOX", mail(1))
        c = ImapClient("127.0.0.1", srv.port, security="none",
                       allow_insecure=True, timeout=5)
        await c.connect()
        await c.login("ada", "secret")
        await c.select("INBOX")
        with pytest.raises(ImapError):
            await c.uid_expunge("1")
        assert not any("EXPUNGE" in l for l in srv.log)
        await c.close()
        await srv.stop()
    asyncio.run(asyncio.wait_for(main(), 10))


DRAFT = b"From: me@x.org\r\nBcc: c@x.org\r\nSubject: wip\r\n\r\nhalf\r\n"


async def seed_drafts(srv, arch, acc, connect):
    srv.box("Drafts")
    srv.attrs["Drafts"] = "\\HasNoChildren \\Drafts"
    c = await seed(srv, arch, acc, connect)
    return c, arch.folder_by_remote(acc, "Drafts")


@scenario
async def test_saved_draft_is_local_at_once_then_uploaded(srv, arch, acc, connect):
    c, drafts = await seed_drafts(srv, arch, acc, connect)
    mid = actions.save_draft(arch, acc, DRAFT)
    (row,) = arch.list_messages(drafts)
    assert row[0] == mid and row[1] is None and "\\Draft" in row[5]
    assert srv.boxes["Drafts"].msgs == []
    report = await sync_account(arch, acc, c)
    assert report.push.done == 1 and arch.pending_ops(acc) == []
    (msg,) = srv.boxes["Drafts"].msgs
    assert "\\Draft" in msg.flags
    (row,) = arch.list_messages(drafts)         # one copy, now with its UID
    assert row[1] is not None and arch.raw_message(row[0]) == DRAFT
    await sync_account(arch, acc, c)
    assert len(arch.list_messages(drafts)) == 1


@scenario
async def test_deleted_draft_is_never_uploaded(srv, arch, acc, connect):
    c, drafts = await seed_drafts(srv, arch, acc, connect)
    mid = actions.save_draft(arch, acc, DRAFT)
    assert actions.delete_message(arch, mid) == "deleted-local"
    report = await sync_account(arch, acc, c)
    assert report.push.done == 0 and report.push.dropped == []
    assert srv.boxes["Drafts"].msgs == [] and arch.pending_ops(acc) == []


@scenario
async def test_unsynced_draft_survives_a_uidvalidity_change(srv, arch, acc, connect):
    c, drafts = await seed_drafts(srv, arch, acc, connect)
    mid = arch.add_message(drafts, DRAFT)       # no UID, upload not done yet
    srv.deliver("Drafts", mail(7))
    await sync_account(arch, acc, c)
    srv.boxes["Drafts"].uidvalidity += 1
    await sync_account(arch, acc, c)
    assert arch.message_location(mid) is not None
    assert len(arch.list_messages(drafts)) == 2


def test_save_draft_needs_a_drafts_folder(tmp_path, monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))
    a = Archive.create(tmp_path / "a.cyletter", "pw")
    acc = a.add_account("home", "imap")
    with pytest.raises(ActionError):
        actions.save_draft(a, acc, DRAFT)
    assert a.pending_ops(acc) == []
    a.close()
