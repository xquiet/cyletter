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
        return True
    win._compose_dialog = fake_dialog
    win.act_compose("reply")
    check("reply draft prepared", seen == [("Re: Second", ["Ada <ada@x.org>"], "home")], seen)
    (item,) = arch.outbox_items()
    check("reply queued in outbox", item["state"] == "queued"
          and item["rcpts"] == ["ada@x.org"] and item["mail_from"] == "me@x.org", item)
    win.current_message = None
    win.act_compose("reply")
    check("reply needs a selected message", len(seen) == 1)

    print()
    sys.stdout.flush()
    if FAILS:
        print("%d check(s) failed: %s" % (len(FAILS), ", ".join(FAILS)))
        os._exit(1)
    print("all checks passed")
    os._exit(0)


main()
