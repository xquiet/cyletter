# SPDX-License-Identifier: GPL-3.0-or-later
"""Local archives: names, folders, copying mail in, encrypted export."""
import os
import stat

import pytest

from cyletter.app import cli
from cyletter.app.config import Paths
from cyletter.app.viewmodel import MailViewModel
from cyletter.core.store import (Archive, LocalArchiveError, WeakPassphrase,
                               WrongPassphrase, kdf, local)
from cyletter.core.sync import ActionError, actions

GOOD = "correct horse battery"


def mail(n):
    return (b"From: s%d@x.org\r\nSubject: msg %d\r\nDate: Sat, 17 Oct 2026 "
            b"10:%02d:00 +0000\r\n\r\nbody %d\r\n" % (n, n, n % 60, n))


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


@pytest.fixture
def arch(tmp_path):
    with Archive.create(tmp_path / "a.cyletter", "pw") as a:
        yield a


def test_create_and_nested_folders(arch):
    keep = local.create(arch, "Keep 2026")
    assert local.local_archives(arch) == [(keep, "Keep 2026")]
    assert local.find(arch, "Keep 2026") == keep
    inv = local.add_path(arch, keep, "Work/Invoices")
    local.add_path(arch, keep, "Work/Offers")           # parent reused
    sub = local.add_folder(arch, keep, "Paid", parent_id=inv)
    assert [p for _f, p, _s, _c in arch.folder_paths(keep)] == [
        "Work", "Work/Invoices", "Work/Invoices/Paid", "Work/Offers"]
    assert arch.folder_info(sub)["kind"] == "local"
    assert arch.folder_info(sub)["remote_name"] is None


@pytest.mark.parametrize("name", [
    "", " lead", "trail ", "dot.", ".hidden", "a/b", "a\\b", "x" * 65,
    "tab\there", "nl\nx", "esc\x1b[1m", "rlo‮cod", "zw​sp", "a<b>",
    "R&D", "semi;colon", "quote'", "..", "nul\x00", 7, None])
def test_names_must_be_simple(arch, name):
    with pytest.raises(LocalArchiveError):
        local.create(arch, name)
    keep = local.find(arch, "Keep") if local.local_archives(arch) \
        else local.create(arch, "Keep")
    with pytest.raises(LocalArchiveError):
        local.add_folder(arch, keep, name)
    assert arch.folders(keep) == []


def test_simple_names_accepted(arch):
    for name in ("Keep", "2026", "Old mail - work_1.2", "Città", "архив"):
        local.add_folder(arch, local.create(arch, name), name)
    assert local.check_name("Città") == "Città"        # NFC


def test_names_are_unique_whatever_the_case(arch):
    arch.add_account("Home", "imap")
    keep = local.create(arch, "Keep")
    for taken in ("Keep", "keep", "HOME"):
        with pytest.raises(LocalArchiveError):
            local.create(arch, taken)
    local.add_folder(arch, keep, "A")
    with pytest.raises(LocalArchiveError):
        local.add_folder(arch, keep, "a")
    with pytest.raises(LocalArchiveError):
        local.add_path(arch, keep, "A")
    with pytest.raises(LocalArchiveError):
        local.add_path(arch, keep, "/".join("x" * 17))
    assert len(arch.folders(keep)) == 1                 # nothing half made


def test_folders_only_in_local_archives(arch):
    srv = arch.add_account("srv", "imap")
    inbox = arch.add_folder(srv, "INBOX", remote_name="INBOX")
    keep = local.create(arch, "Keep")
    with pytest.raises(LocalArchiveError):
        local.add_folder(arch, srv, "New")
    with pytest.raises(LocalArchiveError):
        local.add_folder(arch, keep, "New", parent_id=inbox)
    with pytest.raises(LocalArchiveError):
        local.export(arch, srv, arch.path.parent / "srv.cyletter", GOOD)
    with pytest.raises(LocalArchiveError):
        local.find(arch, "srv")


def test_server_mail_is_copied_in_and_nothing_is_queued(arch):
    srv = arch.add_account("srv", "imap")
    inbox = arch.add_folder(srv, "INBOX", remote_name="INBOX")
    mid = arch.add_message(inbox, mail(1), uid=7, flags="\\Seen")
    keep = local.create(arch, "Keep")
    dest = local.add_folder(arch, keep, "Saved")
    assert actions.copy_message(arch, mid, dest) == "copied"
    assert arch.pending_ops() == []
    ((cid, uid, *_rest),) = arch.list_messages(dest)
    assert uid is None and arch.raw_message(cid) == mail(1)
    assert "\\Seen" in arch.message_location(cid)[2]
    assert arch.message_location(mid)[0] == inbox       # the original stays
    with pytest.raises(actions.ServerRemovalNeeded):    # a move touches the server
        actions.move_message(arch, mid, dest)
    assert arch.message_location(mid)[0] == inbox and arch.pending_ops() == []
    with pytest.raises(ActionError):
        actions.copy_message(arch, cid, inbox)
    # changes to the copy stay local
    actions.mark_read(arch, cid, read=False)
    assert actions.delete_message(arch, cid) == "deleted-local"
    assert arch.pending_ops() == []


def test_move_between_local_archives(arch):
    a, b = local.create(arch, "A"), local.create(arch, "B")
    fa, fb = local.add_folder(arch, a, "X"), local.add_folder(arch, b, "Y")
    mid = arch.add_message(fa, mail(1))
    actions.move_message(arch, mid, fb)
    assert arch.message_location(mid)[0] == fb and arch.pending_ops() == []


def test_view_model_tree_and_targets(arch):
    srv = arch.add_account("srv", "imap")
    inbox = arch.add_folder(srv, "INBOX", remote_name="INBOX")
    sent = arch.add_folder(srv, "Sent", remote_name="Sent")
    mid = arch.add_message(inbox, mail(1), uid=1)
    vm = MailViewModel(arch)
    keep = vm.create_local_archive("Keep")
    _srv_root, root = vm.folder_tree()
    assert (root.label, root.kind, root.account_id, root.children) == \
        ("Keep", "local", keep, [])
    work = vm.add_local_folder(root, "Work")
    node = vm.folder_tree()[1].children[0]
    assert (node.folder_id, node.kind, node.account_id) == (work, "local", keep)
    deep = vm.add_local_folder(node, "2026")
    assert vm.local_archive_name(node) == "Keep"
    assert vm.local_archive_name(vm.folder_tree()[0]) is None
    with pytest.raises(LocalArchiveError):
        vm.add_local_folder(vm.folder_tree()[0], "Nope")
    with pytest.raises(LocalArchiveError):
        vm.add_local_folder(None, "Nope")
    # server mail can go to its own folders and to every local folder
    assert vm.folder_targets(mid) == vm.folder_targets(mid, "copy") == [
        (sent, "Sent"), (work, "Keep/Work"), (deep, "Keep/Work/2026")]
    assert vm.copy(mid, deep) == "copied"
    assert vm.folder_tree()[1].children[0].children[0].label == "2026 (1/1)"
    # local mail moves inside its archive and to other local archives
    other = vm.create_local_archive("Other")
    box = vm.add_local_folder(vm.folder_tree()[2], "Box")
    (row,) = arch.list_messages(deep)
    assert vm.folder_targets(row[0]) == [(work, "Work"), (box, "Other/Box")]
    assert other != keep


@pytest.mark.parametrize("weak", ["", "short", "elevenchars", "aaaaaaaaaaaaaaaa",
                                  "abababababababab", "Keep Archive", None])
def test_export_refuses_a_weak_passphrase(arch, tmp_path, weak):
    keep = local.create(arch, "Keep Archive")
    out = tmp_path / "out.cyletter"
    with pytest.raises(WeakPassphrase):
        local.export(arch, keep, out, weak)
    assert not out.exists()


def test_export_is_an_encrypted_archive_of_its_own(arch, tmp_path):
    keep = local.create(arch, "Keep")
    inv = local.add_path(arch, keep, "Work/Invoices")
    local.add_folder(arch, keep, "Empty")
    other = local.add_folder(arch, local.create(arch, "Other"), "Private")
    arch.add_message(inv, mail(1), flags="\\Seen")
    arch.add_message(inv, mail(2))
    big = b"Subject: SECRET-MARKER\r\n\r\n" + b"SECRET-MARKER line\r\n" * 200
    arch.add_message(arch.folder_child(keep, None, "Work"), big)
    arch.add_message(other, mail(9))
    out = tmp_path / "keep.cyletter"
    done = local.export(arch, keep, out, GOOD)
    assert (done.path, done.folders, done.messages) == (out, 3, 3)
    # private file, single file, no plain text inside
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()
            if p.name.startswith("keep")] == ["keep.cyletter"]
    data = out.read_bytes()
    assert b"SECRET-MARKER" not in data and b"SQLite format 3" not in data
    assert b"Invoices" not in data and b"msg 1" not in data
    # opens only with its own passphrase, not the profile one
    with pytest.raises(WrongPassphrase):
        Archive.open(out, "pw")
    with Archive.open(out, GOOD) as exp:
        assert exp.meta("role") == "user" and exp.meta("name") == "Keep"
        ((aid, name, kind),) = exp.accounts()
        assert (name, kind) == ("Keep", "local")
        paths = {p: (fid, n) for fid, p, _s, n in exp.folder_paths(aid)}
        assert {p: n for p, (_f, n) in paths.items()} == {
            "Work": 1, "Work/Invoices": 2, "Empty": 0}
        rows = exp.list_messages(paths["Work/Invoices"][0])
        assert [exp.raw_message(r[0]) for r in rows] == [mail(1), mail(2)]
        assert [r[5] for r in rows] == ["\\Seen", ""]
        (row,) = exp.list_messages(paths["Work"][0])
        assert exp.raw_message(row[0]) == big           # verbatim
        assert exp.pending_ops() == []
    # the source is untouched
    assert len(arch.list_messages(inv)) == 2


def test_export_never_replaces_a_file(arch, tmp_path):
    keep = local.create(arch, "Keep")
    out = tmp_path / "there.cyletter"
    out.write_bytes(b"precious")
    with pytest.raises(LocalArchiveError):
        local.export(arch, keep, out, GOOD)
    assert out.read_bytes() == b"precious"


def test_failed_export_leaves_no_file(arch, tmp_path, monkeypatch):
    keep = local.create(arch, "Keep")
    arch.add_message(local.add_folder(arch, keep, "F"), mail(1))
    monkeypatch.setattr(Archive, "raw_message",
                        lambda self, mid: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(OSError):
        local.export(arch, keep, tmp_path / "x.cyletter", GOOD)
    assert not [p for p in tmp_path.iterdir() if p.name.startswith("x.cyletter")]


def exported(arch, tmp_path, name="Keep"):
    keep = local.create(arch, name)
    inv = local.add_path(arch, keep, "Work/Invoices")
    arch.add_message(inv, mail(1), flags="\\Seen")
    arch.add_message(inv, mail(2))
    out = tmp_path / (name + ".cyletter")
    local.export(arch, keep, out, GOOD)
    return out


def hostile_file(tmp_path, build):
    path = tmp_path / "hostile.cyletter"
    with Archive.create(path, GOOD, role="user") as h:
        build(h)
    return path


# -- moving server mail in ------------------------------------------------------

def server_and_local(arch, trash=True):
    srv = arch.add_account("srv", "imap")
    inbox = arch.add_folder(srv, "INBOX", remote_name="INBOX")
    if trash:
        arch.add_folder(srv, "Trash", special_use="trash", remote_name="Trash")
    arch.set_folder_sync_state(inbox, 9, None)
    mid = arch.add_message(inbox, mail(1), uid=7, flags="\\Seen")
    dest = local.add_folder(arch, local.create(arch, "Keep"), "Saved")
    return inbox, mid, dest


def test_move_into_local_keeps_the_bytes_and_trashes_on_the_server(arch):
    inbox, mid, dest = server_and_local(arch)
    assert actions.removes_from_server(arch, mid, dest)
    assert not actions.removes_from_server(arch, mid, inbox)
    assert actions.move_message(arch, mid, dest, remove_from_server=True) == "trashed"
    ((cid, uid, *_r),) = arch.list_messages(dest)
    assert uid is None and arch.raw_message(cid) == mail(1)
    assert "\\Seen" in arch.message_location(cid)[2]
    assert arch.list_messages(inbox) == []
    ((_id, _acc, kind, payload),) = arch.pending_ops()
    assert kind == "move" and payload == {
        "folder": "INBOX", "uidvalidity": 9, "uid": 7, "dest": "Trash"}
    assert not actions.removes_from_server(arch, cid, dest)


def test_move_into_local_without_a_trash_deletes_on_the_server(arch):
    _inbox, mid, dest = server_and_local(arch, trash=False)
    assert actions.move_message(arch, mid, dest, remove_from_server=True) == "deleted"
    ((_id, _acc, kind, payload),) = arch.pending_ops()
    assert kind == "delete" and payload["uid"] == 7
    assert len(arch.list_messages(dest)) == 1


def test_move_into_local_is_all_or_nothing(arch, monkeypatch):
    inbox, mid, dest = server_and_local(arch)
    monkeypatch.setattr(Archive, "queue_op",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(OSError):
        actions.move_message(arch, mid, dest, remove_from_server=True)
    assert arch.list_messages(dest) == [] and len(arch.list_messages(inbox)) == 1


def test_view_model_move_needs_the_confirmation(arch):
    inbox, mid, dest = server_and_local(arch)
    vm = MailViewModel(arch)
    assert vm.move_removes_from_server(mid, dest)
    with pytest.raises(actions.ServerRemovalNeeded):
        vm.move(mid, dest)
    assert vm.move(mid, dest, remove_from_server=True) == "trashed"
    (row,) = arch.list_messages(dest)
    assert not vm.move_removes_from_server(row[0], dest)


# -- rename and delete ----------------------------------------------------------

def test_rename_archive_and_folder(arch):
    arch.add_account("Home", "imap")
    keep = local.create(arch, "Keep")
    other = local.create(arch, "Other")
    work = local.add_path(arch, keep, "Work")
    sub = local.add_folder(arch, keep, "Sub", parent_id=work)
    local.add_folder(arch, keep, "Taken")
    mid = arch.add_message(sub, mail(1))
    assert local.rename(arch, keep, "Kept") == "Kept"
    assert local.rename(arch, keep, "KEPT") == "KEPT"           # own name, new case
    for bad in ("other", "home", "a/b", "", "x\x1b[1m"):
        with pytest.raises(LocalArchiveError):
            local.rename(arch, keep, bad)
    assert local.local_archives(arch) == [(keep, "KEPT"), (other, "Other")]
    assert local.rename_folder(arch, work, "Jobs") == "Jobs"
    assert local.rename_folder(arch, work, "JOBS") == "JOBS"
    for bad in ("taken", "a/b", "..", "nl\n"):
        with pytest.raises(LocalArchiveError):
            local.rename_folder(arch, work, bad)
    assert [p for _f, p, _s, _n in arch.folder_paths(keep)] == [
        "JOBS", "JOBS/Sub", "Taken"]
    assert local.find_folder(arch, keep, "JOBS/Sub") == sub
    assert arch.message_location(mid)[0] == sub                 # mail untouched


def test_delete_folder_takes_its_subtree_only(arch):
    keep = local.create(arch, "Keep")
    work = local.add_path(arch, keep, "Work")
    sub = local.add_path(arch, keep, "Work/Sub")
    deep = local.add_path(arch, keep, "Work/Sub/Deep")
    stay = local.add_folder(arch, keep, "Stay")
    for fid, n in ((work, 1), (sub, 2), (deep, 3), (stay, 4)):
        arch.add_message(fid, b"Subject: findme%d\r\n\r\nword%d\r\n" % (n, n))
    assert local.contents(arch, folder_id=sub) == (2, 2)
    assert local.contents(arch, account_id=keep) == (4, 4)
    assert local.delete_folder(arch, sub) == (2, 2)
    assert [p for _f, p, _s, _n in arch.folder_paths(keep)] == ["Stay", "Work"]
    assert arch.search("findme2") == [] and arch.search("findme3") == []
    assert len(arch.search("findme1")) == 1 and len(arch.search("findme4")) == 1
    with pytest.raises(LocalArchiveError):
        local.delete_folder(arch, sub)                          # gone already


def test_delete_archive_and_never_an_account(arch):
    srv = arch.add_account("srv", "imap")
    inbox = arch.add_folder(srv, "INBOX", remote_name="INBOX")
    arch.add_message(inbox, mail(1), uid=1)
    keep = local.create(arch, "Keep")
    arch.add_message(local.add_path(arch, keep, "A/B"), mail(2))
    for call in (lambda: local.delete(arch, srv), lambda: local.rename(arch, srv, "X"),
                 lambda: local.delete_folder(arch, inbox),
                 lambda: local.rename_folder(arch, inbox, "X"),
                 lambda: local.contents(arch, account_id=srv),
                 lambda: local.delete(arch, 999)):
        with pytest.raises(LocalArchiveError):
            call()
    assert local.delete(arch, keep) == (2, 1)
    assert arch.accounts() == [(srv, "srv", "imap")]
    assert len(arch.list_messages(inbox)) == 1 and arch.search("msg 2") == []
    local.create(arch, "Keep")                                  # the name is free


def test_view_model_rename_and_delete_nodes(arch):
    vm = MailViewModel(arch)
    arch.add_account("srv", "imap")
    vm.create_local_archive("Keep")
    root = vm.folder_tree()[1]
    work = vm.add_local_folder(root, "Work")
    arch.add_message(work, mail(1))
    node = vm.folder_tree()[1].children[0]
    assert vm.node_name(node) == "Work" and node.label == "Work (1/1)"
    assert vm.node_contents(node) == (1, 1) and vm.node_folder_ids(node) == {work}
    assert vm.rename_node(node, "Jobs") == "Jobs"
    assert vm.rename_node(root, "Kept") == "Kept"
    assert [n.label for n in vm.folder_tree()] == ["srv", "Kept"]
    for call in (vm.node_name, vm.node_contents, vm.delete_node,
                 lambda n: vm.rename_node(n, "X")):
        for bad in (None, vm.folder_tree()[0]):
            with pytest.raises(LocalArchiveError):
                call(bad)
    assert vm.delete_node(vm.folder_tree()[1].children[0]) == (1, 1)
    assert vm.delete_node(vm.folder_tree()[1]) == (0, 0)
    assert [n.label for n in vm.folder_tree()] == ["srv"]


# -- attached read-only ---------------------------------------------------------

def test_readonly_open_cannot_change_the_file(arch, tmp_path):
    out = exported(arch, tmp_path)
    before = out.read_bytes()
    with local.open_readonly(out, GOOD) as ro:
        assert ro.readonly
        (aid, name, kind), = ro.accounts()
        fid = ro.folder_paths(aid)[-1][0]
        (row, _two) = ro.list_messages(fid)
        for write in (lambda: ro.add_account("x"), lambda: ro.add_folder(aid, "x"),
                      lambda: ro.add_message(fid, mail(5)),
                      lambda: ro.delete_message(row[0]),
                      lambda: ro.set_flags_local(row[0], ""),
                      lambda: ro.delete_account(aid),
                      lambda: ro.change_passphrase("another passphrase")):
            with pytest.raises(Exception):
                write()
        assert len(ro.list_messages(fid)) == 2
    assert out.read_bytes() == before
    with pytest.raises(WrongPassphrase):
        local.open_readonly(out, "pw")
    with pytest.raises(LocalArchiveError):
        local.open_readonly(tmp_path / "missing.cyletter", GOOD)


def test_readonly_open_refuses_another_format(arch, tmp_path, monkeypatch):
    from cyletter.core.store import ArchiveError, schema
    out = exported(arch, tmp_path)
    # a later cyletter whose format this file is not, and cannot be read as
    monkeypatch.setattr(schema, "SCHEMA_VERSION", schema.SCHEMA_VERSION + 1)
    monkeypatch.setattr(schema, "READABLE_VERSIONS", (schema.SCHEMA_VERSION,))
    monkeypatch.setitem(schema.MIGRATIONS, schema.SCHEMA_VERSION - 1,
                        "ALTER TABLE folder ADD COLUMN extra INTEGER;")
    before = out.read_bytes()
    with pytest.raises(ArchiveError):
        local.open_readonly(out, GOOD)
    assert out.read_bytes() == before                           # not upgraded


def test_view_model_attached_file_is_read_only(arch, tmp_path):
    from cyletter.app.viewmodel import SLOT
    out = exported(arch, tmp_path)
    before = out.read_bytes()
    with Archive.create(tmp_path / "b.cyletter", "other-pw") as b:
        vm = MailViewModel(b)
        mine = vm.create_local_archive("Mine")
        box = vm.add_local_folder(vm.folder_tree()[0], "Box")
        slot = vm.attach(out, GOOD)
        for again in (out, b.path):
            with pytest.raises(LocalArchiveError):
                vm.attach(again, GOOD)
        with pytest.raises(WrongPassphrase):
            vm.attach(exported(arch, tmp_path, "Other"), "not it at all")
        _mine, root = vm.folder_tree()
        assert (root.label, root.kind, root.slot) == ("Keep [read-only]", "attached", slot)
        inv = root.children[0].children[0]
        assert inv.label == "Invoices (1/2)" and inv.folder_id > SLOT
        rows, _trunc = vm.messages(inv.folder_id)
        assert [r.subject for r in rows] == ["msg 2", "msg 1"]
        assert [r.unread for r in rows] == [True, False]
        mid = rows[0].message_id
        assert vm.is_read_only(mid) and vm.is_read_only(inv.folder_id)
        assert not vm.is_read_only(box) and not vm.has_older(inv.folder_id)
        assert vm.list_signature(inv.folder_id)[0] == 2
        assert "body 2" in vm.open_message(mid, mark_read=True).text
        assert vm.messages(inv.folder_id)[0][0].unread          # not marked
        # nothing can change it
        for call in (lambda: vm.set_read(mid, True), lambda: vm.toggle_flagged(mid),
                     lambda: vm.delete(mid), lambda: vm.move(mid, box),
                     lambda: vm.move(mid, box, remove_from_server=True),
                     lambda: vm.copy(mid, inv.folder_id)):
            with pytest.raises(ActionError):
                call()
        for call in (lambda: vm.add_local_folder(root, "X"),
                     lambda: vm.rename_node(root, "X"), lambda: vm.delete_node(inv)):
            with pytest.raises(LocalArchiveError):
                call()
        assert not vm.move_removes_from_server(mid, box)
        assert vm.folder_targets(mid) == []
        assert vm.folder_targets(mid, "copy") == [(box, "Mine/Box")]
        # but its mail can be copied into the profile
        assert vm.copy(mid, box) == "copied"
        ((cid, *_r),) = b.list_messages(box)
        assert b.raw_message(cid) == mail(2) and b.pending_ops() == []
        srv = b.add_folder(b.add_account("srv", "imap"), "INBOX", remote_name="INBOX")
        with pytest.raises(ActionError):
            vm.copy(mid, srv)
        # a reply can quote it
        from cyletter.app.config import AccountConfig
        cfg = AccountConfig("srv", "imap.x.org", "u", email="me@x.org")
        assert "msg 2" in vm.prepare_draft("reply", cfg, mid).subject
        vm.detach(slot)
        assert [n.label for n in vm.folder_tree()] == ["Mine", "srv"]
        with pytest.raises(ActionError):
            vm.messages(inv.folder_id)
        vm.attach(out, GOOD)                                    # can come back
        vm.close_attached()
        assert vm.attached == {} and mine
    assert out.read_bytes() == before
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith("Keep")] == \
        ["Keep.cyletter"]


def test_attached_names_are_made_safe(arch, tmp_path):
    path = hostile_file(tmp_path, lambda h: h.add_message(h.add_folder(
        h.add_account("evil\x1b[2J\u202e<b>", "local"), "f\u202e\x07<i>"), mail(1)))
    vm = MailViewModel(arch)
    vm.attach(path, GOOD)
    (root,) = vm.folder_tree()
    text = root.label + root.children[0].label
    assert not set(text) & set("\x1b\u202e\x07<>") and "(1/1)" in text
    vm.close_attached()


# -- import -------------------------------------------------------------------



def test_import_brings_an_export_back(arch, tmp_path):
    out = exported(arch, tmp_path)
    before = out.read_bytes()
    with Archive.create(tmp_path / "b.cyletter", "other-pw") as b:
        (done,) = local.import_file(b, out, GOOD)
        assert (done.path, done.folders, done.messages) == ("Keep", 2, 2)
        (keep,) = [aid for aid, _n in local.local_archives(b)]
        paths = {p: fid for fid, p, _s, _n in b.folder_paths(keep)}
        assert set(paths) == {"Work", "Work/Invoices"}
        rows = b.list_messages(paths["Work/Invoices"])
        assert [b.raw_message(r[0]) for r in rows] == [mail(1), mail(2)]
        assert [r[5] for r in rows] == ["\\Seen", ""]
        assert b.pending_ops() == []
        # the name is taken now: again only under another name
        with pytest.raises(local.NameTaken):
            local.import_file(b, out, GOOD)
        (again,) = local.import_file(b, out, GOOD, name="Keep 2")
        assert again.path == "Keep 2" and len(local.local_archives(b)) == 2
        with pytest.raises(LocalArchiveError):
            local.import_file(b, out, GOOD, name="bad/name")
        assert len(b.accounts()) == 2
    assert out.read_bytes() == before                   # the file is not changed


def test_import_refusals_add_nothing(arch, tmp_path):
    out = exported(arch, tmp_path)
    junk = tmp_path / "junk.cyletter"
    junk.write_bytes(os.urandom(4096))
    tiny = tmp_path / "tiny.cyletter"
    tiny.write_bytes(b"x")
    with Archive.create(tmp_path / "b.cyletter", "other-pw") as b:
        with pytest.raises(WrongPassphrase):
            local.import_file(b, out, "not the passphrase")
        with pytest.raises(WrongPassphrase):
            local.import_file(b, junk, GOOD)
        for bad in (tiny, tmp_path / "missing.cyletter", tmp_path, b.path):
            with pytest.raises(LocalArchiveError.__mro__[1]):       # ArchiveError
                local.import_file(b, bad, "other-pw")
        assert b.accounts() == []




@pytest.mark.parametrize("build", [
    lambda h: h.add_account("evil\x1b[2J", "local"),
    lambda h: h.add_account("a/b", "local"),
    lambda h: h.add_folder(h.add_account("Ok", "local"), "x\u202ey"),
    lambda h: h.add_folder(h.add_account("Ok", "local"), "../up"),
    lambda h: [h.add_folder(h.add_account("Ok", "local"), n) for n in ("A", "a")],
    lambda h: h.add_account("Server", "imap"),              # no local archive
    lambda h: [h.add_account(n, "local") for n in ("One", "one")],
])
def test_import_checks_what_the_file_holds(arch, tmp_path, build):
    path = hostile_file(tmp_path, build)
    local.create(arch, "Mine")
    with pytest.raises(LocalArchiveError):
        local.import_file(arch, path, GOOD)
    assert [n for _a, n, _k in arch.accounts()] == ["Mine"]     # rolled back
    assert arch.folders(local.find(arch, "Mine")) == []


def test_import_limits_depth_and_cleans_flags(arch, tmp_path):
    def deep(h):
        acc, parent = h.add_account("Deep", "local"), None
        for i in range(17):
            parent = h.add_folder(acc, "d%d" % i, parent_id=parent)
    with pytest.raises(LocalArchiveError):
        local.import_file(arch, hostile_file(tmp_path, deep), GOOD)
    assert arch.accounts() == []
    (tmp_path / "hostile.cyletter").unlink()

    def flags(h):
        f = h.add_folder(h.add_account("Flags", "local"), "F")
        h.add_message(f, mail(1), flags="\\Seen $Junk bad\x1b[1m <b> " + "x" * 80
                      + " " + " ".join("k%d" % i for i in range(100)))
    local.import_file(arch, hostile_file(tmp_path, flags), GOOD)
    fid = arch.folder_child(local.find(arch, "Flags"), None, "F")
    kept = arch.list_messages(fid)[0][5].split()
    assert kept[:3] == ["\\Seen", "$Junk", "k0"] and len(kept) == local.FLAGS_MAX


# -- command line -------------------------------------------------------------

@pytest.fixture
def run(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("CYLETTER_HOME", str(home))
    monkeypatch.setenv("CYLETTER_PASSPHRASE", "archive-pw")
    lines, answers = [], []

    def go(*argv):
        return cli.main(list(argv), paths=Paths.default(), out=lines.append,
                        prompt=lambda _p: answers.pop(0))
    go.lines, go.answers, go.home = lines, answers, home
    assert go("init") == 0
    return go


def test_cli_local_archive_round_trip(run, tmp_path, capsys):
    assert run("local", "create", "Keep") == 0
    assert run("local", "create", "keep") == 1                  # taken
    assert run("local", "create", "bad/name") == 1
    assert run("local", "mkdir", "Keep", "Work/Invoices") == 0
    assert run("local", "mkdir", "Nope", "X") == 1
    with Archive.open(run.home / "profile.cyletter", "archive-pw") as a:
        srv = a.add_account("srv", "imap")
        mid = a.add_message(a.add_folder(srv, "INBOX", remote_name="INBOX"),
                            mail(1), uid=1)
    assert run("copy", str(mid), "Keep/Work/Invoices") == 0
    del run.lines[:]
    assert run("local", "list") == 0
    assert run.lines == ["Keep  2 folder(s), 1 message(s)"]
    assert run("folders") == 0
    assert any("Keep/Work/Invoices  [1]" in line for line in run.lines)

    out = tmp_path / "keep.cyletter"
    run.answers[:] = ["weak"]
    assert run("local", "export", "Keep", str(out)) == 1 and not out.exists()
    run.answers[:] = [GOOD, GOOD + "x"]
    assert run("local", "export", "Keep", str(out)) == 1 and not out.exists()
    run.answers[:] = [GOOD, GOOD]
    assert run("local", "export", "Keep", str(out)) == 0
    assert run.lines[-1].endswith("2 folder(s), 1 message(s)")
    run.answers[:] = [GOOD, GOOD]
    assert run("local", "export", "Keep", str(out)) == 1        # never replaced
    with Archive.open(out, GOOD) as exp:
        ((aid, name, kind),) = exp.accounts()
        assert [p for _f, p, _s, _n in exp.folder_paths(aid)] == \
            ["Work", "Work/Invoices"]
    # and back in: the name is taken, so under another one
    run.answers[:] = [GOOD]
    assert run("local", "import", str(out)) == 1
    run.answers[:] = ["wrong passphrase here"]
    assert run("local", "import", str(out), "--name", "Back") == 1
    run.answers[:] = [GOOD]
    assert run("local", "import", str(out), "--name", "Back") == 0
    assert run.lines[-1] == "imported Back: 2 folder(s), 1 message(s)"
    assert run("list", "Back/Work/Invoices") == 0 and "msg 1" in run.lines[-1]
    # the export passphrase is not in the log
    log = (run.home / "logs" / "cyletter.log").read_text()
    assert GOOD not in log
    capsys.readouterr()


def test_cli_move_rename_delete_inspect(run, tmp_path):
    assert run("local", "create", "Keep") == 0
    assert run("local", "mkdir", "Keep", "Work/Old") == 0
    with Archive.open(run.home / "profile.cyletter", "archive-pw") as a:
        srv = a.add_account("srv", "imap")
        mid = a.add_message(a.add_folder(srv, "INBOX", remote_name="INBOX"),
                            mail(1), uid=1)
    assert run("move", str(mid), "Keep/Work/Old") == 0
    assert "moved to the local archive; server copy deleted" in run.lines
    assert run.lines[-1] == "1 change(s) waiting for 'cyletter sync'"
    assert run("local", "rename", "Keep", "Kept") == 0
    assert run("local", "rename", "Kept", "bad/name") == 1
    assert run("local", "rename", "Kept", "Done", "--folder", "Work/Old") == 0
    assert run("local", "rename", "Kept", "X", "--folder", "Work/Old") == 1   # gone
    assert run("list", "Kept/Work/Done") == 0 and "msg 1" in run.lines[-1]

    out = tmp_path / "kept.cyletter"
    run.answers[:] = [GOOD, GOOD]
    assert run("local", "export", "Kept", str(out)) == 0
    before = out.read_bytes()
    del run.lines[:]
    run.answers[:] = [GOOD]
    assert run("local", "inspect", str(out)) == 0
    assert run.lines == ["Kept (local)", "  Kept/Work  [0]", "  Kept/Work/Done  [1]"]
    run.answers[:] = [GOOD]
    assert run("local", "inspect", str(out), "--list", "Work/Done") == 0
    assert "msg 1" in run.lines[-1]
    run.answers[:] = ["wrong passphrase!!"]
    assert run("local", "inspect", str(out)) == 1
    assert out.read_bytes() == before

    assert run("local", "delete", "Kept", "--folder", "Work/Done") == 1      # no --yes
    assert run("local", "delete", "Kept") == 1
    assert run("list", "Kept/Work/Done") == 0
    assert run("local", "delete", "Kept", "--folder", "Work/Done", "--yes") == 0
    assert run.lines[-1] == "deleted Kept/Work/Done: 1 folder(s), 1 message(s)"
    assert run("local", "delete", "Kept", "--yes") == 0
    assert run("local", "delete", "Kept", "--yes") == 1
    assert run("local", "delete", "srv", "--yes") == 1          # never an account
    del run.lines[:]
    assert run("local", "list") == 0 and len(run.lines) == 1 \
        and "no local archives" in run.lines[0]


def test_cli_account_cannot_take_a_local_archive_name(run):
    from cyletter.app.config import AccountConfig
    from cyletter.app.secrets import MemoryStore
    assert run("local", "create", "Keep") == 0
    app = cli.App(Paths.default(), MemoryStore())
    with pytest.raises(cli.CliError):
        app.account_add(AccountConfig("keep", "imap.x.org", "u"), "secret")
    assert app.account_list() is None and "keep" not in run.lines


def test_cli_import_cannot_take_an_account_name(run, tmp_path, arch):
    from cyletter.app.config import AccountConfig, save_accounts
    out = exported(arch, tmp_path, "Home")
    save_accounts(Paths.default().config_file,
                  [AccountConfig("home", "imap.x.org", "u")])
    run.answers[:] = [GOOD]
    assert run("local", "import", str(out)) == 1
    with Archive.open(run.home / "profile.cyletter", "archive-pw") as a:
        assert a.accounts() == []
