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

from cyletter.app.cli import App                      # noqa: E402
from cyletter.app.config import Paths                 # noqa: E402
from cyletter.app.gui import MainWindow               # noqa: E402
from cyletter.app.secrets import MemoryStore          # noqa: E402
from cyletter.core.store import Archive, kdf          # noqa: E402

kdf.KDF_PROFILES[1] = kdf.KdfParams(1, 8, 1)
FAILS = []

MAIL = (b"From: Ada <ada@x.org>\r\nTo: me@x.org\r\nSubject: Quarterly wumpus\r\n"
        b"Date: Sat, 17 Oct 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<p>Hello <a href="https://example.com/offer">offer</a></p>'
        b'<script>alert(1)</script><img src="https://track.example/p.gif">'
        b'<p onclick="x()">tail</p>\r\n')


def total(label):
    """("2026", 3) from the tree label "2026 (3)" or "2026 (1/3)" (1 unread)."""
    name, _, counts = label.rpartition(" (")
    return name, int(counts.rstrip(")").split("/")[-1])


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
    check("context menu entries",
          top == ["Open in a window", "Reply to", "Move to", "Copy to",
                  "Edit as new", "Mark as spam", "Delete"], top)
    window, reply, move, copy, _edit, _spam, delete = [
        c for c in menus[0]._children if not c.isSeparator()]
    shown = []
    win.message_dialog = shown.append
    win.handle(pick(window))
    check("menu opens the message in a window", shown == [target], shown)
    # a double click (or Enter) on a row does the same
    win.handle(widget_ev(yui.YEventReason.Activated))
    check("double click opens the message in a window",
          shown == [target, target], shown)
    win.handle(widget_ev(yui.YEventReason.SelectionChanged))
    check("a single click only fills the reading pane",
          len(shown) == 2 and win.current_message == target, shown)
    del win.message_dialog
    win.current_message = None
    win.handle(pick(win.mi_window))
    check("Message > Open in a window needs a message",
          "select a message" in win.status.text(), win.status.text())
    win.handle(widget_ev(yui.YEventReason.ContextMenuActivated))
    menus.pop(0)
    window, reply, move, copy, _edit, _spam, delete = [
        c for c in menus[0]._children if not c.isSeparator()]
    labels = [(c.label(), c.enabled()) for c in reply._children]
    check("reply to: sender, all, list (off: not list mail)",
          labels == [("Sender", True), ("All", True), ("Mailing list", False)],
          labels)
    composed = []
    real_compose = win.act_compose
    win.act_compose = lambda kind, mid=None: composed.append((kind, mid))
    win.handle(pick(reply._children[1]))
    win.handle(widget_ev(yui.YEventReason.ContextMenuActivated))
    menus.pop(0)
    window, reply, move, copy, _edit, _spam, delete = [
        c for c in menus[0]._children if not c.isSeparator()]
    win.handle(pick(reply._children[2]))          # disabled: no action behind it
    check("reply to all from the menu", composed == [("replyall", target)], composed)
    real_list = win.vm.list_address
    win.vm.list_address = lambda mid: "list@x.org"
    win.handle(widget_ev(yui.YEventReason.ContextMenuActivated))
    menus.pop(0)
    window, reply, move, copy, _edit, _spam, delete = [
        c for c in menus[0]._children if not c.isSeparator()]
    check("list mail: reply to the list offered", reply._children[2].enabled())
    win.handle(pick(reply._children[2]))
    check("reply to the list from the menu",
          composed[-1] == ("replylist", target), composed)
    win.vm.list_address = real_list
    win.act_compose = real_compose
    win.handle(widget_ev(yui.YEventReason.ContextMenuActivated))
    menus.pop(0)
    window, reply, move, copy, _edit, _spam, delete = [
        c for c in menus[0]._children if not c.isSeparator()]
    labels = [c.label() for c in move._children]
    check("move targets are safe labels", labels == ["Drafts", "R&&D ‹b›"], labels)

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
    move = [c for c in menus[-1]._children if not c.isSeparator()][2]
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
    # no Trash in this account: the delete is final, so it asks
    check("final delete from the menu asks and deletes",
          len(asked) == 1 and "for good" in asked[0]
          and arch.message_location(victim) is None, asked)
    # with a Trash the message can come back: no question, and the reader
    # goes on with the next row instead of emptying
    arch.add_folder(acc, "Trash", special_use="trash", remote_name="Trash")
    for uid in (91, 92, 93):
        arch.add_message(inbox, MAIL, uid=uid)
    win.show_folder(inbox)
    first, second = (r.data() for r in win.table._rows[:2])
    last, before_last = (r.data() for r in win.table._rows[:-3:-1])
    win.show_message(first)
    asked.clear()
    win.act_on_message("delete")
    check("trash delete does not ask", asked == []
          and "moved to Trash" in win.status.text(), (asked, win.status.text()))
    check("reader goes on with the next row", win.current_message == second
          and win.table.selectedItem().data() == second, win.current_message)
    win.show_message(last)
    win.act_on_message("delete")
    check("at the end it goes back one row", win.current_message == before_last,
          win.current_message)
    other = win.table._rows[0].data()
    win.act_on_message("delete", mid=other)
    check("deleting another row leaves the reader alone",
          win.current_message == before_last)
    check("menu bar still works after a pick", win.handle(pick(win.mi_quit)) is False)


def local_archive_checks(win, arch, inbox, tmp):
    """File > New local archive / New local folder / Export local archive."""
    yui = win.yui

    def pick(item):
        return type("E", (), {"eventType": lambda s: yui.YEventType.MenuEvent,
                              "item": lambda s: item})()

    def node_item(test):
        return [i for i in win._tree_keep if test(win.tree_nodes[id(i)])][0]

    answers, asked = [], []

    def popup(msg, *a, **k):
        asked.append((msg, k))
        return answers.pop(0)
    win._popup = popup

    answers[:] = ["bad/name"]
    win.handle(pick(win.mi_newlocal))
    check("unsafe archive name refused", "cannot create" in win.status.text()
          and len(arch.accounts()) == 1, win.status.text())
    answers[:] = ["Keep"]
    win.handle(pick(win.mi_newlocal))
    roots = [n.label for n in win.vm.folder_tree()]
    check("local archive listed beside the account", roots == ["home", "Keep"], roots)
    check("name asked in a plain field", asked[-1][1].get("label") == "Name"
          and not asked[-1][1].get("password"))

    win.tree.selectItem(node_item(lambda n: n.kind == "imap" and n.folder_id is None))
    win.handle(pick(win.mi_newfolder))
    check("no local folder inside an account", "select a local archive" in
          win.status.text(), win.status.text())

    win.tree.selectItem(node_item(lambda n: n.kind == "local"))
    node = win.selected_node()
    check("selected tree row maps to its node", node is not None
          and node.kind == "local" and node.folder_id is None)
    answers[:] = ["Saved"]
    win.handle(pick(win.mi_newfolder))
    saved = arch.folder_child(node.account_id, None, "Saved")
    check("folder made and opened", saved is not None
          and win.current_folder == saved, win.status.text())
    answers[:] = ["2026"]
    win.handle(pick(win.mi_newfolder))              # the new folder is selected
    deep = arch.folder_child(node.account_id, saved, "2026")
    check("subfolder made below the selected folder", deep is not None,
          win.status.text())

    mid = arch.add_message(inbox, MAIL, uid=77)
    targets = win.vm.folder_targets(mid, "copy")
    check("local folders offered as copy and move targets",
          (deep, "Keep/Saved/2026") in targets
          and targets == win.vm.folder_targets(mid), targets)
    pending = win.vm.pending_changes()
    win.act_on_message("copy", mid, deep)
    check("copy into the local archive is immediate",
          "message copied" in win.status.text()
          and win.vm.pending_changes() == pending
          and total(win.tree_items[deep].label()) == ("2026", 1), win.status.text())

    out = tmp / "keep.cyletter"
    win.ui.app().askForSaveFileName = lambda *a: str(out)

    def run_blocking(msg, fn, cancellable=False):   # as the real one, no thread
        try:
            return fn(None, []), None
        except Exception as exc:
            return None, exc
    win._run_blocking = run_blocking
    win.tree.selectItem(win.tree_items[deep])
    del asked[:]
    answers[:] = ["weak", "correct horse battery", "typo",
                  "correct horse battery", "correct horse battery"]
    win.handle(pick(win.mi_export))
    check("export asked for a strong passphrase twice", len(asked) == 5
          and all(k.get("password") for _m, k in asked)
          and "at least 12 characters" in asked[1][0]
          and "differ" in asked[3][0], [m for m, _k in asked])
    check("export reported", "exported 1 message(s) in 2 folder(s)" in
          win.status.text(), win.status.text())
    with Archive.open(out, "correct horse battery") as exp:
        ((aid, name, kind),) = exp.accounts()
        check("exported archive opens with its passphrase",
              (name, kind) == ("Keep", "local")
              and [p for _f, p, _s, _n in exp.folder_paths(aid)]
              == ["Saved", "Saved/2026"])
    check("exported file is not plain text", b"wumpus" not in out.read_bytes()
          and b"SQLite format 3" not in out.read_bytes())
    answers[:] = [None]
    out2 = tmp / "never.cyletter"
    win.ui.app().askForSaveFileName = lambda *a: str(out2)
    win.handle(pick(win.mi_export))
    check("no export without a passphrase", not out2.exists())

    # File > Import local archive: the name is taken, so a new one is asked
    win.ui.app().askForExistingFile = lambda *a: str(out)
    del asked[:]
    answers[:] = ["not the passphrase"]
    win.handle(pick(win.mi_import))
    check("import with a wrong passphrase fails", "import failed" in
          win.status.text() and len(arch.accounts()) == 2, win.status.text())
    answers[:] = ["correct horse battery", "Keep", "Back"]
    win.handle(pick(win.mi_import))
    roots = [n.label for n in win.vm.folder_tree()]
    check("import asks another name when taken", roots == ["home", "Keep", "Back"]
          and asked[-1][1].get("label") == "Name"
          and "imported Back: 1 message(s) in 2 folder(s)" in win.status.text(),
          win.status.text())
    answers[:] = ["correct horse battery", None]
    win.handle(pick(win.mi_import))
    check("import cancelled at the name adds nothing", len(arch.accounts()) == 3)

    more_local_checks(win, arch, inbox, out, node_item, pick, answers, asked)
    win._popup = lambda msg, *a, **k: False


def more_local_checks(win, arch, inbox, out, node_item, pick, answers, asked):
    """Move with confirmation, tree context menu, rename, delete, attach."""
    yui = win.yui
    good = "correct horse battery"
    keep = [aid for aid, name, _k in arch.accounts() if name == "Keep"][0]
    saved = arch.folder_child(keep, None, "Saved")
    deep = arch.folder_child(keep, saved, "2026")

    # moving server mail into a local folder asks first
    mid = arch.add_message(inbox, MAIL, uid=78)
    win.show_folder(inbox)
    pending = win.vm.pending_changes()
    del asked[:]
    answers[:] = [None]
    win.act_on_message("move", mid, deep)
    check("move off the server asks first", len(asked) == 1
          and "removed from the server" in asked[0][0]
          and arch.message_location(mid)[0] == inbox
          and win.vm.pending_changes() == pending, win.status.text())
    answers[:] = [True]
    win.act_on_message("move", mid, deep)
    check("confirmed move lands locally and queues the server side",
          arch.message_location(mid) is None
          and arch.folder_signature(deep)[0] == 2
          and win.vm.pending_changes() == pending + 1
          and "server copy" in win.status.text()
          and total(win.tree_items[deep].label()) == ("2026", 2), win.status.text())

    # right-click on the tree
    menus = []
    win.ui.app().openContextMenu = lambda root: menus.append(root) or True

    def tree_menu(item):
        win.tree.selectItem(item)
        win.handle(type("E", (), {
            "eventType": lambda s: yui.YEventType.WidgetEvent,
            "widget": lambda s: win.tree,
            "reason": lambda s: yui.YEventReason.ContextMenuActivated})())
        return {c.label(): c for c in menus[-1]._children}

    check("tree asks for context menus", win.tree.notifyContextMenu())
    entries = tree_menu(node_item(lambda n: n.kind == "imap" and n.folder_id is None))
    check("account menu", list(entries) == [
        "New local archive...", "Import from a file...",
        "Open archive file (read-only)..."], list(entries))
    entries = tree_menu(node_item(lambda n: n.kind == "local" and n.folder_id is None
                                  and n.label == "Keep"))
    check("local archive menu", list(entries) == [
        "New folder...", "Rename...", "Export to a file...", "Delete..."],
        list(entries))
    answers[:] = ["bad/name"]
    win.handle(pick(entries["Rename..."]))
    check("unsafe new name refused", "cannot rename" in win.status.text(),
          win.status.text())
    entries = tree_menu(node_item(lambda n: n.label == "Keep"))
    answers[:] = ["home"]
    win.handle(pick(entries["Rename..."]))
    check("archive cannot take an account's name", "cannot rename" in
          win.status.text(), win.status.text())
    entries = tree_menu(node_item(lambda n: n.label == "Keep"))
    answers[:] = ["Kept"]
    win.handle(pick(entries["Rename..."]))
    roots = [n.label for n in win.vm.folder_tree()]
    check("archive renamed from the tree menu", roots == ["home", "Kept", "Back"]
          and win.ctx_actions == {}, roots)
    entries = tree_menu(win.tree_items[saved])
    check("local folder menu", list(entries) == [
        "New folder...", "Rename...", "Delete..."], list(entries))
    answers[:] = ["Stored"]
    win.handle(pick(entries["Rename..."]))
    check("folder renamed", arch.folder_info(saved)["name"] == "Stored"
          and win.tree_items[saved].label() == "Stored", win.status.text())

    # delete: says what goes, and only goes on a yes
    win.show_folder(deep)
    win.tree.selectItem(win.tree_items[saved])
    del asked[:]
    answers[:] = [None]
    win.handle(pick(win.mi_dellocal))
    check("delete tells what is lost", len(asked) == 1
          and "1 subfolder(s)" in asked[0][0] and "2 message(s)" in asked[0][0]
          and arch.folder_info(saved) is not None, asked)
    win.tree.selectItem(win.tree_items[saved])
    answers[:] = [True]
    win.handle(pick(win.mi_dellocal))
    check("folder deleted with what was below", arch.folder_info(saved) is None
          and arch.folder_info(deep) is None and win.current_folder is None
          and len(win.table._rows) == 0, win.status.text())
    win.tree.selectItem(node_item(lambda n: n.kind == "imap" and n.folder_id is None))
    answers[:] = [True]
    win.handle(pick(win.mi_dellocal))
    check("an account is never deleted this way",
          [n for _a, n, _k in arch.accounts()][0] == "home"
          and "select a local archive" in win.status.text(), win.status.text())
    win.tree.selectItem(node_item(lambda n: n.label == "Kept"))
    answers[:] = [True]
    win.handle(pick(win.mi_dellocal))
    check("local archive deleted",
          [n for _a, n, _k in arch.accounts()] == ["home", "Back"])

    # an archive file opened read-only beside the profile
    before = out.read_bytes()
    win.ui.app().askForExistingFile = lambda *a: str(out)
    answers[:] = ["not the passphrase"]
    win.handle(pick(win.mi_attach))
    check("attach with a wrong passphrase fails", "cannot open" in
          win.status.text() and not win.vm.attached, win.status.text())
    answers[:] = [good]
    win.handle(pick(win.mi_attach))
    roots = [n.label for n in win.vm.folder_tree()]
    check("attached file shown read-only in the tree",
          roots == ["home", "Back", "Keep [read-only]"], roots)
    att = node_item(lambda n: n.slot and n.folder_id is not None
                    and n.label.startswith("2026"))
    att_fid = win.tree_nodes[id(att)].folder_id
    win.tree.selectItem(att)
    win.handle(type("E", (), {"eventType": lambda s: yui.YEventType.WidgetEvent,
                              "widget": lambda s: win.tree,
                              "reason": lambda s: None})())
    check("attached folder lists its mail", win.current_folder == att_fid
          and len(win.table._rows) == 1, win.status.text())
    amid = win.table._rows[0].data()
    win.show_message(amid)
    check("attached message opens", "wumpus" in win.current_rendered.subject)
    del asked[:]
    for verb in ("delete", "flag", "unread"):
        win.act_on_message(verb, amid)
    check("attached mail cannot be changed", not asked
          and "read-only" in win.status.text(), win.status.text())
    back = [aid for aid, name, _k in arch.accounts() if name == "Back"][0]
    dest = arch.folder_paths(back)[0][0]
    count = arch.folder_signature(dest)[0]
    win.act_on_message("copy", amid, dest)
    check("attached mail copies into a local archive",
          arch.folder_signature(dest)[0] == count + 1, win.status.text())
    entries = tree_menu(win.tree_items[att_fid])      # the tree was redrawn
    check("attached menu only closes", list(entries) == ["Close archive file"],
          list(entries))
    for item in (win.mi_newfolder, win.mi_rename, win.mi_dellocal, win.mi_export):
        answers[:] = ["X", True]
        win.tree.selectItem(win.tree_items[att_fid])
        win.handle(pick(item))
    check("local actions refuse an attached file", out.read_bytes() == before
          and len(arch.accounts()) == 2)
    entries = tree_menu(win.tree_items[att_fid])
    win.handle(pick(entries["Close archive file"]))
    check("closing the file takes it off the screen", not win.vm.attached
          and win.current_folder is None and len(win.table._rows) == 0
          and [n.label for n in win.vm.folder_tree()] == ["home", "Back"])
    check("attached file untouched", out.read_bytes() == before
          and not [p for p in out.parent.iterdir() if p.name.startswith(out.name + "-")])
    win.handle(pick(win.mi_detach))
    check("nothing to close says so", "select an opened archive file" in
          win.status.text())


def main():
    tmp = Path(tempfile.mkdtemp())
    arch = Archive.create(tmp / "a.cyletter", "pw")
    acc = arch.add_account("home", "imap")
    inbox = arch.add_folder(acc, "INBOX", remote_name="INBOX")
    mid = arch.add_message(inbox, MAIL, uid=1)
    app = App(Paths(tmp / "c.toml", tmp / "a.cyletter"), MemoryStore(),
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
    # two views: the header block, then the mail body, each its own document
    frames = re.findall(r'<iframe[^>]*src="(/htmlview/[^"]+)"', page)
    check("page: header and body iframes", len(frames) == 2
          and page.count('sandbox=""') == 2, frames)
    head_src, src = frames[0], frames[-1]
    check("page: message content not inlined", "track.example" not in page
          and "alert(1)" not in page)
    frame = {"Sec-Fetch-Dest": "iframe"}
    status, headers, doc = get(base + src, frame)
    head_doc = get(base + head_src, frame)[2]
    check("headers: their own document", "ada@x.org" in head_doc
          and "Quarterly wumpus" in head_doc and "tail" not in head_doc, head_doc)
    check("doc: no header block for the mail to restyle",
          "ada@x.org" not in doc and "Quarterly wumpus" not in doc, doc)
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

    check("blocked remote content is said, not only shown by a button",
          win.lbl_remote.text() == win.REMOTE_BLOCKED
          and win.btn_remote_sender.isEnabled(), win.lbl_remote.text())
    win.handle(type("E", (), {"eventType": lambda s: win.yui.YEventType.WidgetEvent,
                              "widget": lambda s: win.btn_remote_sender})())
    check("always for this sender: loaded now and remembered",
          win.view.allowRemote() and win.lbl_remote.text() == ""
          and not win.btn_remote.isEnabled()
          and win.vm.remote_allowed(win.current_rendered), win.status.text())
    win.show_message(mid)
    check("next message of that sender loads its pictures", win.view.allowRemote()
          and win.lbl_remote.text() == "")
    win.vm.forget_remote_senders()
    win.show_message(mid)
    check("forgotten sender is blocked again", not win.view.allowRemote()
          and win.lbl_remote.text() == win.REMOTE_BLOCKED)

    win.vm.plain_text = True
    win.view.setHtml(win.vm.body_for_view(win.current_rendered))
    time.sleep(0.3)
    page = get(base + "/")[2]
    src2 = re.findall(r'<iframe[^>]*src="(/htmlview/[^"]+)"', page)[-1]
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
    real_html_dialog = win._html_dialog
    win._html_dialog = shown.append
    win.sync_log.append("12:00:00 WARNING cyletter.core.sync.push: change 1 <b>dropped</b>")
    win.handle(type("E", (), {"eventType": lambda s: win.yui.YEventType.MenuEvent,
                              "item": lambda s: win.mi_report})())
    check("sync report shows the run, problems first, escaped",
          shown and "FAILED" in shown[0] and "Problems (1)" in shown[0]
          and shown[0].index("Problems (1)") < shown[0].index("Everything")
          and "<b>dropped" not in shown[0] and "&lt;b&gt;dropped" in shown[0], shown)
    win._html_dialog = real_html_dialog

    win._popup = lambda msg, *a, **k: shown.append((msg, k)) or True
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
    from cyletter.app.config import AccountConfig, save_accounts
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

    # a stored draft opens in the compose window; sent, it leaves Drafts
    arch.outbox_delete(item["id"])
    acc_id = arch.folder_info(inbox)["account_id"]
    drafts = arch.add_folder(acc_id, "Drafts", special_use="drafts",
                             remote_name="Drafts")
    dmid = arch.add_message(drafts, b"From: old@x.org\r\nTo: bob@x.org\r\n"
                                    b"Subject: wip\r\n\r\nhalf\r\n", uid=1)
    win.show_folder(inbox)
    win.show_message(mid2)
    del seen[:]
    win.act_compose("edit")
    check("edit as new keeps the message", seen == [("Second", ["me@x.org"], "home")]
          and arch.message_location(mid2) is not None, seen)
    arch.outbox_delete(arch.outbox_items()[0]["id"])
    win.show_folder(drafts)
    win.show_message(dmid)
    del seen[:]
    win._compose_dialog = lambda draft, name: None
    win.act_compose("edit")
    check("cancelled edit keeps the draft", arch.message_location(dmid) is not None)
    win._compose_dialog = fake_dialog
    win.handle(type("E", (), {"eventType": lambda s: win.yui.YEventType.MenuEvent,
                              "item": lambda s: win.mi_edit})())
    (item,) = arch.outbox_items()
    check("draft edited and queued", seen == [("wip", ["bob@x.org"], "home")]
          and item["mail_from"] == "me@x.org" and item["rcpts"] == ["bob@x.org"], seen)
    check("sent draft left the Drafts folder", arch.message_location(dmid) is None
          and win.current_message is None
          and dmid not in [i.data() for i in win.table._rows])
    # Save draft: the new copy replaces the one that was opened
    from cyletter.app.gui import SAVED_DRAFT
    old = arch.add_message(drafts, b"From: old@x.org\r\nSubject: v1\r\n\r\nx\r\n", uid=2)
    win.show_folder(drafts)
    win.show_message(old)

    def saving_dialog(draft, account_name):
        draft.subject = "v2"
        win.vm.save_draft(draft, account_name)
        return SAVED_DRAFT
    win._compose_dialog = saving_dialog
    win.act_compose("edit")
    kept = [(r[3], r[1]) for r in arch.list_messages(drafts)]
    check("saved draft replaces the old one", kept == [("v2", None)]
          and "draft saved" in win.status.text(), (kept, win.status.text()))
    check("nothing was queued for sending", len(arch.outbox_items()) == 1)
    win._compose_dialog = fake_dialog
    win.show_folder(inbox)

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
    from cyletter.app.config import Preferences, load_accounts, save_preferences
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
    check("older button served", "er messages" in get(base + "/")[2])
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
        logging.getLogger("cyletter.core.sync.push").warning(
            "change 1 (flags) dropped: NO gone")
    win._sync_fn = warning_sync
    win.start_sync()
    win.runner._thread.join(5)
    win.handle(tick)
    check("sync report captured the run", any("dropped" in l for l in win.sync_log),
          win.sync_log)
    check("problem counted in the status line", "1 problem(s)" in win.status.text(),
          win.status.text())

    # sync preferences: what a change to a message syncs, and the periodic
    # full sync
    kinds = []
    win.auto_sync = True
    win._sync_fn = lambda: kinds.append("full")
    win._quick_fn = lambda: kinds.append("quick")

    def set_prefs(**kw):
        save_preferences(app.paths.config_file, Preferences(**kw))
        win._sync_prefs = None          # what saving in the dialog does

    def settle():
        win.handle(tick)
        if win.runner._thread is not None:
            win.runner._thread.join(5)
        win.handle(tick)
    set_prefs()
    win.last_full_sync = time.monotonic()
    win.after_change("flagged")
    settle()
    check("a change starts a quick sync by default", kinds == ["quick"], kinds)
    set_prefs(sync_after_change="all")
    win.after_change("flagged")
    settle()
    check("'all' makes it a full sync", kinds == ["quick", "full"], kinds)
    set_prefs(sync_after_change="manual", sync_every=0)
    win.after_change("flagged")
    check("'manual' asks for no sync", not win.sync_requested)
    win.last_full_sync = time.monotonic() - 3600
    settle()
    check("no periodic sync when it is off", kinds == ["quick", "full"], kinds)
    set_prefs(sync_every=5)
    win.last_full_sync = time.monotonic() - 299
    settle()
    check("periodic sync waits for its time", kinds == ["quick", "full"], kinds)
    win.last_full_sync = time.monotonic() - 301
    settle()
    settle()
    check("periodic full sync runs once when due",
          kinds == ["quick", "full", "full"], kinds)
    win.request_sync()
    win.request_sync(full=True)
    win.request_sync()
    settle()
    check("a full sync asked for is not downgraded", kinds[-1] == "full"
          and len(kinds) == 4, kinds)
    win.auto_sync, win._quick_fn = False, None
    set_prefs(delay_send=True)

    # context menu on a list row: Move to, Copy to, Delete
    if win.has_context_menu:
        context_menu_checks(win, arch, inbox)
    else:
        print("skip context menu: this python-manatools has none")

    # Message > Move to... / Copy to...: the folder comes from a popup
    win.show_folder(inbox)
    win.show_message(win.table._rows[0].data())
    offered = []
    win.choose_folder = lambda title, ok, targets: offered.append((title, targets)) or None
    pending_before = win.vm.pending_changes()
    win.handle(type("E", (), {"eventType": lambda s: win.yui.YEventType.MenuEvent,
                              "item": lambda s: win.mi_copy})())
    check("copy offers folders; cancelling does nothing", len(offered) == 1
          and offered[0][1] and win.vm.pending_changes() == pending_before, offered)
    win.choose_folder = lambda title, ok, targets: targets[0][0]
    win.handle(type("E", (), {"eventType": lambda s: win.yui.YEventType.MenuEvent,
                              "item": lambda s: win.mi_copy})())
    check("copy from the Message menu is queued",
          win.vm.pending_changes() == pending_before + 1
          and "cop" in win.status.text(), win.status.text())
    del win.choose_folder

    # a large message is parsed behind a popup, not on the UI thread
    big = arch.add_message(inbox, MAIL + b"<p>" + b"x" * (2 * 1024 * 1024) + b"</p>",
                           uid=501)
    behind = []
    real_blocking = win._run_blocking

    def blocking(message, fn, cancellable=False):
        behind.append((message, threading.current_thread().name))
        return real_blocking(message, fn, cancellable)
    win._run_blocking = blocking
    win.show_folder(inbox)
    win.show_message(big)
    check("large message opens through the waiting popup",
          len(behind) == 1 and "large message (2.0 MB)" in behind[0][0]
          and win.current_message == big
          and "Quarterly wumpus" in win.current_rendered.subject, behind)
    win.show_message([r.data() for r in win.table._rows if r.data() != big][0])
    check("a normal message does not", len(behind) == 1)
    win._run_blocking = real_blocking
    arch.delete_message(big)
    win.show_folder(inbox)

    # Message > Search all mail...: the list shows the matches until a
    # folder is picked; a sync or an action keeps the search on screen
    win._popup = lambda msg, *a, **k: "wumpus"
    win.handle(type("E", (), {"eventType": lambda s: win.yui.YEventType.MenuEvent,
                              "item": lambda s: win.mi_search})())
    found = len(win.table._rows)
    check("search fills the list", found > 0 and win.current_folder is None
          and win.search_text == "wumpus" and "found for wumpus" in win.status.text()
          and not win.btn_older.isEnabled(), win.status.text())
    win.show_message(win.table._rows[0].data())
    win.act_on_message("flag")
    check("an action keeps the search and the open message",
          win.search_text == "wumpus" and len(win.table._rows) == found
          and win.current_message == win.table._rows[0].data())
    win.runner.done.set()
    win.poll_sync()
    check("a sync end keeps the search", win.search_text == "wumpus"
          and win.current_folder is None and len(win.table._rows) == found)
    win._popup = lambda msg, *a, **k: "   "
    win.handle(type("E", (), {"eventType": lambda s: win.yui.YEventType.MenuEvent,
                              "item": lambda s: win.mi_search})())
    check("an empty search changes nothing", win.search_text == "wumpus")
    win.show_folder(inbox)
    check("picking a folder leaves the search", win.search_text is None)

    local_archive_checks(win, arch, inbox, tmp)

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
    from cyletter.core.mime import Draft
    check("compose dialog builds", MainWindow._compose_dialog(
        win, Draft(from_addr="me@x.org"), "home") is None and len(built) == 1)
    win.preferences_dialog()
    win.outbox_dialog()
    check("preferences and outbox dialogs build", len(built) == 3)
    win.show_manual()
    check("manual dialog builds", len(built) == 4)
    win.show_about()
    check("about dialog builds", len(built) == 5)
    win.accounts_dialog()
    check("accounts dialog builds", len(built) == 6)
    shown_mid = arch.add_message(inbox, MAIL, uid=777)
    win.clear_reader()
    plain, win.vm.plain_text = win.vm.plain_text, False
    win.message_dialog(shown_mid)
    win.vm.plain_text = plain
    views = []

    def walk(w):
        if type(w).__name__.startswith("YHtmlView"):
            views.append(w)
        for c in getattr(w, "_children", []):
            walk(c)
    walk(built[-1])
    check("message dialog builds with header and body views",
          len(built) == 7 and len(views) == 2, (len(built), views))
    head_html, body_html = (v.html() if hasattr(v, "html") else v._html
                            for v in views) if len(views) == 2 else ("", "")
    check("message dialog: headers apart from the body",
          "Quarterly wumpus" in head_html and "Quarterly wumpus" not in body_html
          and "tail" in body_html, (head_html, body_html))
    check("message dialog: remote content blocked, reader untouched",
          len(views) == 2 and not views[1].allowRemote()
          and views[1].remoteContentBlocked() and win.current_message is None,
          [views[1].allowRemote(), views[1].remoteContentBlocked(),
           win.current_message])
    check("message dialog marks the message read",
          not [r for r in win.vm.messages(inbox)[0]
               if r.message_id == shown_mid][0].unread)
    app_meta = win.ui.app()
    check("about metadata set", app_meta.application_name == "cyletter"
          and "python-manatools" in app_meta.credits, app_meta.application_name)
    win.factory.createPopupDialog = real_popup

    # Outbox > Edit: back to the compose window; dropped, it waits as before
    win.auto_sync = False
    from cyletter.core.mime import Draft as _D
    oid = win.vm.queue_draft(_D(from_addr="me@x.org", to=["bob@x.org"], subject="s",
                                body="old text"), "home", 600)
    before = [i for i in arch.outbox_items() if i["id"] == oid][0]["send_after"]
    seen = []
    win._compose_dialog = lambda draft, name: seen.append((draft.body, name)) and None
    win.edit_outbox(oid)
    now = [i for i in arch.outbox_items() if i["id"] == oid][0]["send_after"]
    check("dropped edit leaves the message waiting as it was",
          seen and "old text" in seen[0][0] and seen[0][1] == "home"
          and now == before, (seen, now, before))

    def resend(draft, name):
        draft.body = "new text"
        win.vm.queue_draft(draft, name, 600)
        return 600
    win._compose_dialog = resend
    win.edit_outbox(oid)
    left = [i["id"] for i in arch.outbox_items()]
    check("edited message replaces the old one", oid not in left
          and any(b"new text" in arch.outbox_raw(i) for i in left), left)
    for i in left:
        arch.outbox_delete(i)
    del win._compose_dialog

    # File > Accounts...: new password, sign in again, remove
    (home_acc,) = load_accounts(app.paths.config_file)
    app.secrets.set("imap:home", "old")
    check("sign in again is for OAuth accounts",
          "Change password" in win.sign_in_again(home_acc))
    win._popup = lambda msg, *a, **k: ""
    check("no password typed changes nothing", win.change_password(home_acc) is None
          and app.secrets.get("imap:home") == "old")
    win._popup = lambda msg, *a, **k: "typed"
    tried = []

    def blocking(message, fn, cancellable=False):
        tried.append(message)
        try:
            return fn(threading.Event(), []), None
        except Exception as exc:
            return None, exc
    win._run_blocking = blocking
    said = win.change_password(home_acc)        # host "h" does not exist
    check("a password that cannot be tried is not stored",
          said.startswith("password not changed") and len(tried) == 1
          and app.secrets.get("imap:home") == "old", said)
    from cyletter.core.mime import Draft as _Draft
    win.vm.queue_draft(_Draft(from_addr="me@x.org", to=["bob@x.org"], subject="s",
                              body="b"), "home", 600)
    asked = []
    win._popup = lambda msg, *a, **k: asked.append(msg) or False
    check("remove asks, and says what is lost", win.remove_account(home_acc) is None
          and "not touched" in asked[0] and "not sent yet" in asked[0]
          and load_accounts(app.paths.config_file) != [], asked)
    win._popup = lambda msg, *a, **k: True
    win.show_folder(inbox)
    said = win.remove_account(home_acc)
    check("account removed with its mail and password", "removed" in said
          and load_accounts(app.paths.config_file) == []
          and arch.find_account("home") is None
          and app.secrets.get("imap:home") is None, said)
    check("window forgets the folder it showed", win.current_folder is None
          and win.current_message is None and len(win.table._rows) == 0)

    print()
    sys.stdout.flush()
    if FAILS:
        print("%d check(s) failed: %s" % (len(FAILS), ", ".join(FAILS)))
        os._exit(1)
    print("all checks passed")
    os._exit(0)


main()
