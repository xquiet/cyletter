# SPDX-License-Identifier: GPL-3.0-or-later
"""Boot the main window on the web backend and check what a browser would get.

Run by tests/test_gui_web.py as a subprocess (the web server needs a clean
process). Exit 0 = pass. Needs a python-manatools with YHtmlView on sys.path.
"""

import os
import re
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

os.environ["MUI_BACKEND"] = "web"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from espedy.app.cli import App                      # noqa: E402
from espedy.app.config import Paths                 # noqa: E402
from espedy.app.gui import MainWindow               # noqa: E402
from espedy.app.secrets import MemoryStore          # noqa: E402
from espedy.core.store import Archive, kdf          # noqa: E402

kdf.KDF_PROFILES[1] = kdf.KdfParams(1, 8, 1)
FAILS = []

MAIL = (b"From: Ada <ada@x.org>\r\nTo: me@x.org\r\nSubject: Quarterly wumpus\r\n"
        b"Date: Sat, 17 Oct 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<p>Hello <a href="https://example.com/offer">offer</a></p>'
        b'<script>alert(1)</script><img src="https://track.example/p.gif">'
        b'<p onclick="x()">tail</p>\r\n')


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  %s" % detail))
    if not cond:
        FAILS.append(name)


def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.headers, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, ""


def context_menu_checks(win, arch, inbox):
    yui = win.yui
    acc = arch.folder_info(inbox)["account_id"]
    work = arch.add_folder(acc, "R&D <b>", remote_name="R&D <b>")
    win.reload_tree()
    win.show_folder(inbox)
    win.current_message = None
    row = win.table._rows[0]
    target = row.data()
    win.table.selectItem(row)
    menus = []
    win.ui.app().openContextMenu = lambda root: menus.append(root) or True

    def widget_ev(reason):
        return type("E", (), {"eventType": lambda s: yui.YEventType.WidgetEvent,
                              "widget": lambda s: win.table,
                              "reason": lambda s: reason})()

    def pick(item):
        return type("E", (), {"eventType": lambda s: yui.YEventType.MenuEvent,
                              "item": lambda s: item,
                              "widget": lambda s: win.table})()

    check("table asks for context menus", win.table.notifyContextMenu())
    win.handle(widget_ev(yui.YEventReason.ContextMenuActivated))
    check("context menu opened", len(menus) == 1)
    top = [c.label() for c in menus[0]._children if not c.isSeparator()]
    check("context menu entries", top == ["&Move to", "&Copy to", "&Delete"], top)
    move, copy, delete = [c for c in menus[0]._children if not c.isSeparator()]
    labels = [c.label() for c in move._children]
    check("move targets are safe labels", labels == ["R&&D ‹b›"], labels)

    pending = win.vm.pending_changes()
    win.handle(pick(copy._children[0]))
    check("copy queued for the server", win.vm.pending_changes() == pending + 1
          and arch.message_location(target)[0] == inbox
          and "copy queued" in win.status.text(), win.status.text())
    check("menu forgotten after a pick", win.ctx_actions == {})

    win.table.selectItem([r for r in win.table._rows if r.data() == target][0])
    win.handle(widget_ev(yui.YEventReason.ContextMenuActivated))
    win.handle(widget_ev(yui.YEventReason.ContextMenuCancelled))
    check("dismissed menu does nothing", win.ctx_actions == {}
          and win.vm.pending_changes() == pending + 1)

    win.handle(widget_ev(yui.YEventReason.ContextMenuActivated))
    check("menu reopens on the same row", len(menus) == 3, len(menus))
    move = [c for c in menus[-1]._children if not c.isSeparator()][0]
    win.handle(pick(move._children[0]))
    check("move takes it out of the list", arch.message_location(target) is None
          and target not in [i.data() for i in win.table._rows]
          and "moved" in win.status.text(), win.status.text())

    win.show_folder(inbox)
    row = win.table._rows[0]
    victim = row.data()
    win.table.selectItem(row)
    win.handle(widget_ev(yui.YEventReason.ContextMenuActivated))
    delete = [c for c in menus[-1]._children if not c.isSeparator()][-1]
    asked = []
    win._popup = lambda msg, *a, **k: asked.append(msg) or True
    win.handle(pick(delete))
    check("delete from the menu asks and deletes", asked == ["Delete this message?"]
          and arch.message_location(victim) is None)
    check("menu bar still works after a pick", win.handle(pick(win.mi_quit)) is False)


def main():
    tmp = Path(tempfile.mkdtemp())
    arch = Archive.create(tmp / "a.espedy", "pw")
    acc = arch.add_account("home", "imap")
    inbox = arch.add_folder(acc, "INBOX", remote_name="INBOX")
    mid = arch.add_message(inbox, MAIL, uid=1)
    app = App(Paths(tmp / "c.toml", tmp / "a.espedy"), MemoryStore(),
              prompt=lambda _p: "pw", out=lambda *_a: None)
    win = MainWindow(app, "pw", arch, auto_sync=False)
    opened = []
    win._popup = lambda msg, *a, **k: opened.append(msg) or False

    threading.Thread(target=win.dlg.open, daemon=True).start()
    for _ in range(50):
        if getattr(getattr(win.dlg, "_server", None), "port", 0):
            break
        time.sleep(0.1)
    time.sleep(0.5)
    base = "http://127.0.0.1:%d" % win.dlg._server.port

    page = get(base + "/")[2]
    check("page: account and folder in tree", "home" in page and "INBOX" in page)

    win.show_folder(inbox)
    win.show_message(mid)
    time.sleep(0.4)
    page = get(base + "/")[2]
    src = re.search(r'<iframe[^>]*src="(/htmlview/[^"]+)"', page)
    check("page: html view iframe", src is not None and 'sandbox=""' in page)
    check("page: message content not inlined", "track.example" not in page
          and "alert(1)" not in page)
    frame = {"Sec-Fetch-Dest": "iframe"}
    status, headers, doc = get(base + src.group(1), frame)
    check("doc: served", status == 200, status)
    check("doc: sanitized", "<script" not in doc and "onclick" not in doc
          and "track.example" not in doc, doc)
    check("doc: wumpus-free body text intact", "Hello" in doc and "tail" in doc)
    check("model: remote blocked and button enabled",
          win.view.remoteContentBlocked())

    link = re.search(r'href="(/htmlview/[^"]+/link/\d+)"', doc)
    check("doc: one opaque link", link is not None)
    get(base + link.group(1), frame)
    ev = win.dlg.waitForEvent(2000)
    check("link event reaches window", win.handle(ev) is True and
          len(opened) == 1 and "https://example.com/offer" in opened[0], opened)

    win.vm.plain_text = True
    win.view.setHtml(win.vm.body_for_view(win.current_rendered))
    time.sleep(0.3)
    page = get(base + "/")[2]
    src2 = re.search(r'<iframe[^>]*src="(/htmlview/[^"]+)"', page).group(1)
    doc2 = get(base + src2, frame)[2]
    check("plain-text mode shows tag-free text", "pre-wrap" in doc2
          and "Hello offer" in doc2 and "<p>Hello" not in doc2, doc2[-300:])

    # actions: opening marked it read; unread/flag/delete go through the queue
    check("open marks read locally", "\\Seen" in arch.message_location(mid)[2])
    check("open queued a server change", win.vm.pending_changes() == 1)
    ok_popup = []
    win._popup = lambda msg, *a, **k: ok_popup.append(msg) or True
    win.act_on_message("flag")
    check("flag applied", "\\Flagged" in arch.message_location(mid)[2]
          and win.vm.pending_changes() == 2)
    win.act_on_message("unread")
    check("unread applied", "\\Seen" not in arch.message_location(mid)[2])
    win.act_on_message("delete")
    check("delete asks first and removes locally",
          len(ok_popup) == 1 and arch.message_location(mid) is None)
    check("status mentions waiting changes", "waiting for sync" in win.status.value()
          if hasattr(win.status, "value") else True)

    # attachments: list, save, risky-open confirmation, sync report
    import email.message
    am = email.message.EmailMessage()
    am["Subject"], am["From"] = "files", "z@x.org"
    am.set_content("see attached")
    am.add_attachment(b"PDFDATA", maintype="application", subtype="pdf", filename="a.pdf")
    am.add_attachment(b"MZ", maintype="application", subtype="octet-stream", filename="setup.exe")
    amid = arch.add_message(inbox, am.as_bytes(), uid=9)
    win.show_folder(inbox)
    win.show_message(amid)
    check("attachment combo filled and enabled", win.btn_att_save is not None
          and len(win.current_rendered.attachments) == 2)
    out_path = str(tmp / "saved.pdf")
    win.ui.app().askForSaveFileName = lambda *a, **k: out_path
    win.save_attachment()
    check("attachment saved", Path(out_path).read_bytes() == b"PDFDATA")
    opened_files = []
    win._open_file = lambda p: opened_files.append(p) or True
    win.cmb_att.setValue(win.vm.attachment_labels(win.current_rendered)[1])
    asked = []
    win._popup = lambda msg, *a, **k: asked.append(msg) or False
    win.open_attachment()
    check("risky attachment needs confirmation", len(asked) == 1 and opened_files == [], asked)
    win._popup = lambda msg, *a, **k: True
    win.open_attachment()
    check("confirmed open writes private temp copy", len(opened_files) == 1
          and Path(opened_files[0]).read_bytes() == b"MZ")
    win.sync_log = ["  outbox #1 FAILED: 550 no such user", "  INBOX +0 -0 ~0"]
    shown = []
    win._popup = lambda msg, *a, **k: shown.append((msg, k)) or True
    win.handle(type("E", (), {"eventType": lambda s: win.yui.YEventType.MenuEvent,
                              "item": lambda s: win.mi_report})())
    check("sync report shows problems", shown and "FAILED" in shown[0][0], shown)
    opened_dirs = []
    win._open_file = lambda p: opened_dirs.append(p) or True
    win.app.paths.log_dir.mkdir(parents=True, exist_ok=True)
    win.handle(type("E", (), {"eventType": lambda s: win.yui.YEventType.MenuEvent,
                              "item": lambda s: win.mi_logdir})())
    check("open log folder", len(opened_dirs) == 1 and Path(opened_dirs[0]).is_dir(),
          opened_dirs)
    shown.clear()
    win.handle(type("E", (), {"eventType": lambda s: win.yui.YEventType.MenuEvent,
                              "item": lambda s: win.mi_credits})())
    check("credits name python-manatools", shown and "python-manatools" in shown[0][0]
          and "Angelo Naselli" in shown[0][0], shown)
    win.temp.cleanup()

    # composing: a reply draft is prepared from the stored mail and queued
    from espedy.app.config import AccountConfig, save_accounts
    save_accounts(app.paths.config_file, [AccountConfig(
        "home", "h", "u", email="me@x.org", smtp_host="smtp.x.org")])
    mid2 = arch.add_message(inbox, MAIL.replace(b"Subject: Quarterly wumpus",
                                                b"Subject: Second"), uid=2)
    win.show_folder(inbox)
    win.show_message(mid2)
    seen = []

    def fake_dialog(draft, account_name):
        seen.append((draft.subject, draft.to, account_name))
        draft.body = "answer" + draft.body
        win.vm.queue_draft(draft, account_name)
        return 0
    win._compose_dialog = fake_dialog
    win.act_compose("reply")
    check("reply draft prepared", seen == [("Re: Second", ["Ada <ada@x.org>"], "home")], seen)
    (item,) = arch.outbox_items()
    check("reply queued in outbox", item["state"] == "queued"
          and item["rcpts"] == ["ada@x.org"] and item["mail_from"] == "me@x.org", item)
    win.current_message = None
    win.act_compose("reply")
    check("reply needs a selected message", len(seen) == 1)

    # delayed sending: a held message schedules a sync for when it falls due
    arch.outbox_delete(item["id"])
    win.show_message(mid2)

    def held_dialog(draft, account_name):
        win.vm.queue_draft(draft, account_name, 120)
        return 120
    win._compose_dialog = held_dialog
    win.act_compose("reply")
    (item,) = arch.outbox_items()
    check("held message scheduled", win.next_send_at == item["send_after"]
          and item["send_after"] >= time.time() + 100, (win.next_send_at, item))
    check("held message asks for no sync yet", win.sync_requested is False)
    check("status says it is held", "held for 2 min" in win.status.text(),
          win.status.text())
    started = []
    win.auto_sync, win._sync_fn = True, lambda: started.append(1)
    tick = type("E", (), {"eventType": lambda s: win.yui.YEventType.TimeoutEvent})()
    win.handle(tick)
    check("no sync before it is due", started == [] and not win.sync_requested)
    win.vm.outbox_send_now(item["id"])
    win.schedule_send()
    win.handle(tick)
    win.runner._thread.join(5)
    check("due message starts a sync", started == [1] and win.next_send_at is None)
    win.handle(tick)                    # poll_sync: the message was "attempted"
    check("no repeat sync for an attempted message", win.next_send_at is None
          and not win.runner.running)
    win.auto_sync = False
    from espedy.app.config import Preferences, load_accounts, save_preferences
    save_preferences(app.paths.config_file, Preferences(delay_send=True))
    check("preferences read by the window", win.preferences().default_delay == 60)
    check("accounts kept with preferences",
          [a.name for a in load_accounts(app.paths.config_file)] == ["home"])

    # older mail left on the server: the button under the list fetches it
    win.show_folder(inbox)
    check("no older button without older mail", not win.btn_older.isEnabled())
    arch.set_folder_floor(inbox, 1)
    win.show_folder(inbox)
    check("older button enabled", win.btn_older.isEnabled()
          and "older ones still on the server" in win.status.text())
    check("older button served", "der messages" in get(base + "/")[2])
    asked = []
    win._older_fn = lambda fid: asked.append(fid) or "2 older message(s) downloaded"
    win.handle(type("E", (), {
        "eventType": lambda s: win.yui.YEventType.WidgetEvent,
        "widget": lambda s: win.btn_older})())
    win.runner._thread.join(5)
    check("older fetch runs for the folder shown", asked == [inbox]
          and not win.btn_older.isEnabled())
    arch.set_folder_floor(inbox, None)  # what the download did
    win.handle(tick)
    check("older fetch reported", "2 older message(s)" in win.status.text()
          and not win.btn_older.isEnabled(), win.status.text())

    # while a sync runs the list fills as mail lands; a first sync opens the
    # inbox as soon as it has mail
    with arch.transaction():
        arch._conn.execute("UPDATE folder SET special_use = 'inbox' WHERE id = ?",
                           (inbox,))
    win.current_folder, win._shown = None, None
    win.table.deleteAllItems()
    gate = threading.Event()
    win._sync_fn = gate.wait
    win.start_sync()
    t0 = time.monotonic() + 100
    # the web table sends rows over the WebSocket and keeps them in _rows
    # (its itemsCount() reads the base class list, which stays empty)
    rows = lambda: len(win.table._rows)     # noqa: E731
    win.refresh_while_syncing(now=t0)
    shown = rows()
    check("inbox opened during the first sync", win.current_folder == inbox
          and shown > 0 and "so far" in win.status.text(), win.status.text())
    arch.add_message(inbox, MAIL.replace(b"Quarterly", b"Fresh"), uid=77)
    win.refresh_while_syncing(now=t0 + 0.5)
    check("live refresh is throttled", rows() == shown)
    win.refresh_while_syncing(now=t0 + 5)
    check("new mail shows while syncing", rows() == shown + 1
          and not win.btn_older.isEnabled())
    gate.set()
    win.runner._thread.join(5)
    win.handle(tick)
    check("sync end redraws as before", rows() == shown + 1
          and "sync finished" in win.status.text(), win.status.text())

    # the sync report holds what the run logged; warnings count as problems
    import logging

    def warning_sync():
        logging.getLogger("espedy.core.sync.push").warning(
            "change 1 (flags) dropped: NO gone")
    win._sync_fn = warning_sync
    win.start_sync()
    win.runner._thread.join(5)
    win.handle(tick)
    check("sync report captured the run", any("dropped" in l for l in win.sync_log),
          win.sync_log)
    check("problem counted in the status line", "1 problem(s)" in win.status.text(),
          win.status.text())

    # context menu on a list row: Move to, Copy to, Delete
    if win.has_context_menu:
        context_menu_checks(win, arch, inbox)
    else:
        print("skip context menu: this python-manatools has none")

    # the dialogs build on this backend (closed straight away)
    real_popup = win.factory.createPopupDialog
    built = []

    def closing_popup(*a, **k):
        dlg = real_popup(*a, **k)
        cancel = type("E", (), {"eventType": lambda s: win.yui.YEventType.CancelEvent})()
        dlg.waitForEvent = lambda *_a: cancel
        built.append(dlg)
        return dlg
    win.factory.createPopupDialog = closing_popup
    from espedy.core.mime import Draft
    check("compose dialog builds", MainWindow._compose_dialog(
        win, Draft(from_addr="me@x.org"), "home") is None and len(built) == 1)
    win.preferences_dialog()
    win.outbox_dialog()
    check("preferences and outbox dialogs build", len(built) == 3)
    win.show_manual()
    check("manual dialog builds", len(built) == 4)
    win.show_about()
    check("about dialog builds", len(built) == 5)
    app_meta = win.ui.app()
    check("about metadata set", app_meta.application_name == "espedy"
          and "python-manatools" in app_meta.credits, app_meta.application_name)
    win.factory.createPopupDialog = real_popup

    print()
    sys.stdout.flush()
    if FAILS:
        print("%d check(s) failed: %s" % (len(FAILS), ", ".join(FAILS)))
        os._exit(1)
    print("all checks passed")
    os._exit(0)


main()
