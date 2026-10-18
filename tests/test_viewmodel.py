# SPDX-License-Identifier: GPL-3.0-or-later
import threading

import pytest

from espedy.app.viewmodel import LIST_LIMIT, MailViewModel, SyncRunner
from espedy.core.store import Archive, kdf


def mail(n):
    return (b"From: s%d@x.org\r\nSubject: msg %d\r\nDate: Sat, 17 Oct 2026 "
            b"10:%02d:00 +0000\r\n\r\nbody\r\n" % (n, n, n % 60))


@pytest.fixture
def vm(tmp_path, monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))
    a = Archive.create(tmp_path / "a.espedy", "pw")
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
    assert set(labels) == {"INBOX (2)", "Work"}
    assert labels["Work"].folder_id is not None
    (proj,) = labels["Work"].children
    assert proj.label == "Projects (1)" and proj.folder_id == vm.ids["proj"]


def test_messages_newest_first_and_unread(vm):
    rows, truncated = vm.messages(vm.ids["inbox"])
    assert [r.subject for r in rows] == ["msg 2", "msg 1"] and not truncated
    assert [r.unread for r in rows] == [True, False]


def test_list_is_capped(tmp_path, monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))
    with Archive.create(tmp_path / "b.espedy", "pw") as a:
        acc = a.add_account("x", "local")
        f = a.add_folder(acc, "Big")
        with a.transaction():
            for n in range(LIST_LIMIT + 5):
                a.add_message(f, mail(n), uid=n + 1)
        rows, truncated = MailViewModel(a).messages(f)
        assert len(rows) == LIST_LIMIT and truncated


def test_open_message_modes(vm):
    mid = vm.archive.list_messages(vm.ids["inbox"])[0][0]
    r = vm.open_message(mid)
    assert "From: s1@x.org" in vm.headers_text(r)
    html_view = vm.body_for_view(r)
    assert html_view.endswith(r.html) and "<table" in html_view and "s1@x.org" in html_view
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

    gate = threading.Event()
    slow = SyncRunner()
    assert slow.start(gate.wait)
    assert not slow.start(lambda: None)        # refuses a second concurrent run
    gate.set()
    slow.done.wait(2)


def test_headers_are_escaped_inside_the_view(vm):
    from espedy.core.mime import render_message
    r = render_message(b"From: <b>Boss</b> <ceo@x.org>\r\nTo: a@x.org\r\n"
                       b"Subject: <img src=x onerror=alert(1)>\x1b]0;pwn\x07\r\n\r\nhi")
    doc = vm.headers_html(r)
    assert "<b>" not in doc and "<img" not in doc and "\x1b" not in doc
    assert "&lt;b&gt;Boss" in doc and "&lt;img src=x" in doc
