# SPDX-License-Identifier: GPL-3.0-or-later
import threading

import pytest

from cyletter.app.viewmodel import LIST_LIMIT, MailViewModel, SyncRunner
from cyletter.core.store import Archive, kdf


def mail(n):
    return (b"From: s%d@x.org\r\nSubject: msg %d\r\nDate: Sat, 17 Oct 2026 "
            b"10:%02d:00 +0000\r\n\r\nbody\r\n" % (n, n, n % 60))


@pytest.fixture
def vm(tmp_path, monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))
    a = Archive.create(tmp_path / "a.cyletter", "pw")
    acc = a.add_account("home", "imap")
    work = a.add_folder(acc, "Work")
    proj = a.add_folder(acc, "Projects", parent_id=work)
    inbox = a.add_folder(acc, "INBOX")
    a.add_message(inbox, mail(1), uid=1, flags="\\Seen")
    a.add_message(inbox, mail(2), uid=2)
    a.add_message(proj, mail(3), uid=1)
    v = MailViewModel(a)
    v.ids = {"inbox": inbox, "proj": proj}
    yield v
    a.close()


def test_folder_tree_nesting_and_counts(vm):
    (root,) = vm.folder_tree()
    labels = {c.label: c for c in root.children}
    assert set(labels) == {"INBOX (1/2)", "Work"}      # one unread of two
    assert labels["Work"].folder_id is not None
    (proj,) = labels["Work"].children
    assert proj.label == "Projects (1/1)" and proj.folder_id == vm.ids["proj"]
    # read mail shows the total alone, and the count follows the flags
    mid = vm.archive.list_messages(vm.ids["proj"])[0][0]
    with vm.archive.transaction():
        vm.archive._conn.execute(
            "UPDATE message SET flags = ? WHERE id = ?", ("\\Seen", mid))
    (root,) = vm.folder_tree()
    work = [c for c in root.children if c.label == "Work"][0]
    assert work.children[0].label == "Projects (1)"
    assert vm.archive.folder_unread() == {vm.ids["inbox"]: 1}


def test_messages_newest_first_and_unread(vm):
    rows, truncated = vm.messages(vm.ids["inbox"])
    assert [r.subject for r in rows] == ["msg 2", "msg 1"] and not truncated
    assert [r.unread for r in rows] == [True, False]


def test_list_signature_changes_when_mail_lands(vm):
    inbox = vm.ids["inbox"]
    before = vm.list_signature(inbox)
    assert before[0] == 2
    vm.archive.add_message(inbox, mail(9), uid=9)
    assert vm.list_signature(inbox) != before
    assert vm.list_signature(vm.ids["proj"])[0] == 1

def test_has_older_follows_the_fetch_floor(vm):
    inbox = vm.ids["inbox"]
    assert not vm.has_older(inbox) and not vm.has_older(None)
    vm.archive.set_folder_floor(inbox, 1)
    assert vm.has_older(inbox)


def test_list_is_capped(tmp_path, monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))
    with Archive.create(tmp_path / "b.cyletter", "pw") as a:
        acc = a.add_account("x", "local")
        f = a.add_folder(acc, "Big")
        with a.transaction():
            for n in range(LIST_LIMIT + 5):
                a.add_message(f, mail(n), uid=n + 1)
        rows, truncated = MailViewModel(a).messages(f)
        assert len(rows) == LIST_LIMIT and truncated
        # the newest LIST_LIMIT, newest first, and the query itself is
        # limited: the list never loads the whole folder to show a part
        newest = a.list_messages(f)[::-1][:LIST_LIMIT]
        assert [r.message_id for r in rows] == [m[0] for m in newest]
        assert a.newest_messages(f, 3) == a.list_messages(f)[::-1][:3]


def test_open_message_modes(vm):
    mid = vm.archive.list_messages(vm.ids["inbox"])[0][0]
    r = vm.open_message(mid)
    assert "From: s1@x.org" in vm.headers_text(r)
    assert vm.body_for_view(r) == r.html
    assert "<table" in vm.headers_html(r) and "s1@x.org" in vm.headers_html(r)
    vm.plain_text = True
    assert "pre-wrap" in vm.body_for_view(r)


def test_sync_runner_reports_error_and_success():
    ok = SyncRunner()
    assert ok.start(lambda: None)
    assert ok.done.wait(2) and ok.error is None and ok.status == "sync finished"
    bad = SyncRunner()

    def boom():
        raise RuntimeError("nope")
    bad.start(boom)
    assert bad.done.wait(2) and "nope" in bad.status

    noted = SyncRunner()
    assert noted.start(lambda: "3 older message(s)", status="loading...")
    assert noted.status in ("loading...", "3 older message(s)")
    assert noted.done.wait(2) and noted.status == "3 older message(s)"

    gate = threading.Event()
    slow = SyncRunner()
    assert slow.start(gate.wait)
    assert not slow.start(lambda: None)        # refuses a second concurrent run
    gate.set()
    slow.done.wait(2)


def test_headers_are_escaped_inside_the_view(vm):
    from cyletter.core.mime import render_message
    r = render_message(b"From: <b>Boss</b> <ceo@x.org>\r\nTo: a@x.org\r\n"
                       b"Subject: <img src=x onerror=alert(1)>\x1b]0;pwn\x07\r\n\r\nhi")
    doc = vm.headers_html(r)
    assert "<b>" not in doc and "<img" not in doc and "\x1b" not in doc
    assert "&lt;b&gt;Boss" in doc and "&lt;img src=x" in doc


def test_mail_css_cannot_reach_the_header_block(vm):
    """Headers and body are separate documents: a style rule or an overlay
    in the mail has no header block to hide or to cover."""
    from cyletter.core.mime import render_message
    r = render_message(
        b"From: Mallory <m@evil.example>\r\nTo: a@x.org\r\nSubject: s\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b"<style>table:first-of-type{display:none}</style>"
        b"<div style='position:fixed;top:0;left:0'>From: Your Bank</div>hi")
    body = vm.body_for_view(r)
    assert "m@evil.example" not in body and "<table" not in body
    assert "Your Bank" in body                  # the forgery stays in the body
    head = vm.headers_html(r)
    assert "m@evil.example" in head and "Your Bank" not in head
    assert "<style" not in head and "position" not in head


def test_outbox_hold_release_and_cancel(vm, monkeypatch):
    from cyletter.app import viewmodel
    from cyletter.core.mime import Draft
    monkeypatch.setattr(viewmodel.time, "time", lambda: 1000.0)
    draft = Draft(from_addr="me@x.org", to=["bob@x.org"], subject="<b>held</b>",
                  body="x")
    held = vm.queue_draft(draft, "home", delay=90)
    soon = vm.queue_draft(Draft(from_addr="me@x.org", to=["cy@x.org"], body="y"),
                          "home")
    assert vm.next_send_due(0) == 1000 and vm.next_send_due(1000) == 1090
    rows = {r.outbox_id: r for r in vm.outbox_rows()}
    assert (rows[held].state, rows[held].when) == ("held", "in 2 min")
    assert rows[held].subject == "‹b›held‹/b›"                 # no markup in cells
    assert (rows[soon].state, rows[soon].when) == ("queued", "next sync")
    assert vm.outbox_summary() == "1 to send, 1 held, next in 2 min"
    vm.outbox_send_now(held)
    assert vm.outbox_rows()[0].state == "queued" and vm.next_send_due(1000) is None
    vm.archive.outbox_update(soon, state="failed", error="550 no")
    assert vm.outbox_summary() == "1 to send, 1 FAILED (Compose > Outbox)"
    vm.outbox_send_now(soon)                                    # retry
    assert all(r.state == "queued" for r in vm.outbox_rows())
    assert vm.outbox_cancel(held) is True
    assert [r.outbox_id for r in vm.outbox_rows()] == [soon]
    assert vm.outbox_cancel(held) is False          # gone: nothing to cancel
    # a message a sync has taken is with the server: not cancelled, not
    # edited, and shown as what it is
    assert vm.archive.outbox_claim(soon, 2000.0)
    (row,) = vm.outbox_rows()
    assert (row.state, row.when) == ("sending", "now")
    assert vm.outbox_cancel(soon) is False
    with pytest.raises(KeyError):
        vm.outbox_take(soon, "me@x.org")
    assert [i["state"] for i in vm.archive.outbox_items()] == ["sending"]


def test_folder_targets_same_account_without_current(vm):
    a = vm.archive
    acc = a.folder_info(vm.ids["inbox"])["account_id"]
    for fid in (vm.ids["inbox"], vm.ids["proj"]):
        with a.transaction():
            a._conn.execute("UPDATE folder SET remote_name = name WHERE id = ?",
                            (fid,))
    odd = a.add_folder(acc, "R&D <i>\x1b[2J", remote_name="R&D")
    a.add_folder(acc, "NoSelect")                 # no server name: not a target
    other = a.add_account("other", "imap")
    a.add_folder(other, "Elsewhere", remote_name="Elsewhere")
    mid = a.list_messages(vm.ids["inbox"])[0][0]
    targets = vm.folder_targets(mid)
    assert [fid for fid, _ in targets] == [vm.ids["proj"], odd] or \
        [fid for fid, _ in targets] == [odd, vm.ids["proj"]]
    labels = dict(targets)
    assert labels[vm.ids["proj"]] == "Work/Projects"
    assert labels[odd] == "R&&D ‹i›[2J"
    assert vm.folder_targets(99999) == []


def test_move_and_copy_through_the_view_model(vm):
    a = vm.archive
    loc = a.add_account("Local", "local")
    f1, f2 = a.add_folder(loc, "A"), a.add_folder(loc, "B")
    mid = a.add_message(f1, mail(7))
    assert vm.folder_targets(mid) == [(f2, "B")]
    assert vm.copy(mid, f2) == "copied"
    vm.move(mid, f2)
    assert a.message_location(mid)[0] == f2
    assert len(a.list_messages(f2)) == 2 and a.list_messages(f1) == []


def test_edit_a_draft(vm):
    from types import SimpleNamespace
    a = vm.archive
    acc = a.folder_info(vm.ids["inbox"])["account_id"]
    drafts = a.add_folder(acc, "Drafts", special_use="drafts")
    mid = a.add_message(drafts, b"From: old@x.org\r\nTo: b@x.org\r\nBcc: c@x.org\r\n"
                                b"Subject: wip\r\n\r\nhalf\r\n", uid=1)
    inbox_mid = vm.messages(vm.ids["inbox"])[0][0].message_id
    assert vm.is_draft(mid) and not vm.is_draft(inbox_mid)
    assert not vm.is_draft(None) and not vm.is_draft(5 * 10 ** 12)
    cfg = SimpleNamespace(sender_address=lambda: "me@x.org", email="me@x.org")
    d = vm.prepare_draft("edit", cfg, mid)
    assert (d.from_addr, d.to, d.bcc, d.subject) == \
        ("me@x.org", ["b@x.org"], ["c@x.org"], "wip")
    assert d.body.strip() == "half"
    assert vm.queue_draft(d, "home") > 0


def test_save_draft_through_the_view_model(vm):
    from cyletter.core.mime import ComposeError, Draft
    from cyletter.core.sync.actions import ActionError
    a = vm.archive
    d = Draft(from_addr="me@x.org", subject="wip", body="half")
    with pytest.raises(ActionError):            # no Drafts folder yet
        vm.save_draft(d, "home")
    with pytest.raises(ActionError):
        vm.save_draft(d, "nobody")
    acc = a.folder_info(vm.ids["inbox"])["account_id"]
    a.add_folder(acc, "Drafts", special_use="drafts", remote_name="Drafts")
    mid = vm.save_draft(d, "home")
    assert vm.is_draft(mid) and vm.pending_changes() == 1
    with pytest.raises(ComposeError):
        vm.save_draft(Draft(from_addr="me@x.org", to=["nope"]), "home")
    assert vm.delete(mid) == "deleted-local"


def test_list_shows_the_address_beside_a_name_that_looks_like_one():
    from cyletter.app.viewmodel import _sender_shown
    assert _sender_shown("Ada <ada@x.org>") == "Ada"
    assert _sender_shown("ada@x.org") == "ada@x.org"
    assert _sender_shown('"security@bank.example" <x@evil.example>') == \
        "security@bank.example <x@evil.example>"
    assert _sender_shown("") == ""


def test_risky_attachment_is_marked_before_its_name(vm):
    from cyletter.core.mime import render_message
    r = render_message(
        b"From: a@x.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
        b"Content-Type: text/plain\r\n\r\nhi\r\n--b\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\r\nMZ\r\n--b\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Disposition: attachment; filename=\"notes.txt\"\r\n\r\nx\r\n--b--\r\n")
    risky, plain = vm.attachment_labels(r)
    assert risky.startswith("[can run code] invoice.pdf.exe")
    assert plain.startswith("notes.txt")


def test_delete_is_final_only_without_a_way_back(tmp_path):
    with Archive.create(tmp_path / "d.cyletter", "pw") as a:
        acc = a.add_account("srv", "imap")
        inbox = a.add_folder(acc, "INBOX", remote_name="INBOX")
        loc = a.add_folder(a.add_account("Mine", "local"), "Kept")
        m1 = a.add_message(inbox, mail(1), uid=1)
        m2 = a.add_message(loc, mail(2))
        vm = MailViewModel(a)
        assert vm.delete_is_final(m1)               # no Trash in the account
        trash = a.add_folder(acc, "Trash", special_use="trash", remote_name="Trash")
        assert not vm.delete_is_final(m1)           # it only moves there
        m3 = a.add_message(trash, mail(3), uid=1)
        assert vm.delete_is_final(m3)               # already in the Trash
        assert vm.delete_is_final(m2)               # a local message


def test_mark_spam_moves_server_mail_to_junk(tmp_path):
    from cyletter.core.sync.actions import ActionError
    with Archive.create(tmp_path / "s.cyletter", "pw") as a:
        acc = a.add_account("srv", "imap")
        inbox = a.add_folder(acc, "INBOX", remote_name="INBOX")
        loc = a.add_folder(a.add_account("Mine", "local"), "Kept")
        m1 = a.add_message(inbox, mail(1), uid=1)
        m2 = a.add_message(loc, mail(2))
        vm = MailViewModel(a)
        with pytest.raises(ActionError, match="no Junk folder"):
            vm.mark_spam(m1)
        junk = a.add_folder(acc, "Junk", special_use="junk", remote_name="Junk")
        with pytest.raises(ActionError, match="on a server"):
            vm.mark_spam(m2)                        # a local message
        vm.mark_spam(m1)
        # the row goes; the next sync brings it back inside Junk
        assert a.message_location(m1) is None
        assert vm.pending_changes() == 1            # the move is queued
        m3 = a.add_message(junk, mail(3), uid=1)
        with pytest.raises(ActionError, match="already"):
            vm.mark_spam(m3)


def test_new_passphrase_must_be_given_twice_alike():
    from cyletter.app.viewmodel import new_passphrase_problem
    assert "Enter" in new_passphrase_problem("", "")
    assert "differ" in new_passphrase_problem("correct horse", "correct horsf")
    assert new_passphrase_problem("correct horse", "correct horse") is None


def test_outbox_message_can_be_taken_back_for_editing(vm, monkeypatch):
    from cyletter.app import viewmodel
    from cyletter.core.mime import Draft
    monkeypatch.setattr(viewmodel.time, "time", lambda: 1000.0)
    oid = vm.queue_draft(Draft(from_addr="Me <me@x.org>", to=["Bob <bob@x.org>"],
                               cc=["cy@x.org"], bcc=["hid@x.org"],
                               subject="plan", body="first text"), "home", 60)
    draft, account, restore = vm.outbox_take(oid, "Me <me@x.org>")
    assert account == "home" and draft.subject == "plan"
    assert draft.body.strip() == "first text"
    assert draft.to == ["Bob <bob@x.org>"] and draft.cc == ["cy@x.org"]
    assert draft.bcc == ["hid@x.org"]           # from the envelope, not a header
    # held while it is edited: a sync must not send the old text
    (item,) = vm.archive.outbox_items()
    assert item["send_after"] > 1000 + 3600 * 24 * 365
    vm.outbox_restore(oid, restore)             # the edit was dropped
    (item,) = vm.archive.outbox_items()
    assert item["send_after"] == 1060
    # sent again from the compose window: the old one leaves the outbox
    draft, account, restore = vm.outbox_take(oid, "Me <me@x.org>")
    draft.body = "second text"
    new = vm.queue_draft(draft, account, 0)
    vm.outbox_cancel(oid)
    (item,) = vm.archive.outbox_items()
    assert item["id"] == new and sorted(item["rcpts"]) == \
        ["bob@x.org", "cy@x.org", "hid@x.org"]
    assert b"second text" in vm.archive.outbox_raw(new)
    with pytest.raises(KeyError):
        vm.outbox_take(oid, "Me <me@x.org>")
    vm.outbox_restore(oid, restore)             # gone: nothing to restore


def test_sync_report_puts_problems_first_and_escapes(vm):
    lines = ["12:00:00 INFO    cyletter.app: sync started",
             "12:00:01 WARNING cyletter.core.sync.push: change 1 <b>dropped</b>"]
    doc = vm.report_html(lines, lines[1:])
    assert doc.index("Problems (1)") < doc.index("Everything the last run logged")
    assert "<b>dropped" not in doc and doc.count("&lt;b&gt;dropped") == 2
    assert "No problems" in vm.report_html(lines[:1], [])


def test_remote_content_can_be_allowed_per_sender(vm):
    from cyletter.core.mime import render_message

    def msg(sender):
        return render_message(b"From: " + sender + b"\r\nSubject: s\r\n\r\nx")
    news = msg(b"News <News@Shop.example>")
    assert not vm.remote_allowed(news)
    assert vm.allow_remote_sender(news) == "news@shop.example"
    assert vm.remote_allowed(news)
    assert vm.remote_allowed(msg(b"other name <news@shop.example>"))
    assert not vm.remote_allowed(msg(b"News <news@shop.example.evil.example>"))
    # no single sender address: nothing to remember, nothing allowed
    for odd in (b"", b"nobody", b"a@x.org, news@shop.example"):
        assert vm.allow_remote_sender(msg(odd)) == "" and not vm.remote_allowed(msg(odd))
    assert vm.allow_remote_sender(news) == "news@shop.example"      # no duplicate
    assert vm._remote_senders() == ["news@shop.example"]
    # a damaged list means "nobody", not a crash
    vm.archive.set_meta("remote_senders", "{not json")
    assert not vm.remote_allowed(news)
    vm.allow_remote_sender(news)
    assert vm.forget_remote_senders() == 1 and not vm.remote_allowed(news)


def test_search_gives_list_rows_newest_first(vm, monkeypatch):
    inbox = vm.ids["inbox"]
    a = vm.archive
    old = a.add_message(inbox, mail(41).replace(b"Subject: ", b"Subject: wumpus "), uid=41)
    new = a.add_message(inbox, mail(42).replace(b"Subject: ", b"Subject: wumpus "), uid=42)
    with a.transaction():
        a._conn.execute("UPDATE message SET date = 100 WHERE id = ?", (old,))
        a._conn.execute("UPDATE message SET date = 200 WHERE id = ?", (new,))
    rows, truncated = vm.search("wumpus")
    assert [r.message_id for r in rows] == [new, old] and not truncated
    assert rows[0].unread and "wumpus" in rows[0].subject
    assert vm.search("no such word anywhere") == ([], False)
    assert vm.search("   ") == ([], False)
    monkeypatch.setattr(type(vm), "SEARCH_LIMIT", 1)
    rows, truncated = vm.search("wumpus")
    assert len(rows) == 1 and truncated


def test_opened_message_is_parsed_once_for_a_reply(vm, monkeypatch):
    from cyletter.app import viewmodel
    from cyletter.app.config import AccountConfig
    calls = []
    real = viewmodel.render_message

    def counting(raw):
        calls.append(len(raw))
        return real(raw)
    monkeypatch.setattr(viewmodel, "render_message", counting)
    cfg = AccountConfig("home", "h", "u", email="me@x.org", smtp_host="s")
    first, second = [r[0] for r in vm.archive.list_messages(vm.ids["inbox"])][:2]
    seen = []
    r = vm.open_message(first, render=lambda raw: seen.append(raw) or real(raw))
    assert len(seen) == 1 and calls == []           # the caller's renderer was used
    assert vm.message_size(first) == len(seen[0])
    reply = vm.prepare_draft("reply", cfg, first)
    assert calls == [] and reply.subject.startswith("Re:")      # not parsed again
    assert vm.prepare_draft("forward", cfg, first).subject.startswith("Fwd:")
    vm.prepare_draft("reply", cfg, second)          # another message: parsed
    assert len(calls) == 1
    # the list address: from the open message, else from the headers alone
    assert vm.list_address(first) == "" and len(calls) == 1
    assert vm.list_address(second) == "" and calls[-1] < vm.message_size(second)
    assert vm.list_address(None) == "" and vm.list_address(999999) == ""
    assert r.subject and vm.message_size(999999) == 0
