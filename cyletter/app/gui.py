# SPDX-License-Identifier: GPL-3.0-or-later
"""Main window on python-manatools: folders, message list, HTML reading pane.

Needs a python-manatools that provides createHtmlView (YHtmlView). The window
is a thin shell over MailViewModel; all decisions live there.
"""

import logging
import os
import threading
import time
import webbrowser

from cyletter.core.mime import ComposeError, TempFiles, is_risky, safe_name, save_to
from cyletter.core.smtp import describe_wait
from cyletter.core.sync import WINDOW
from cyletter.core.textsafe import safe_label
from cyletter.core.urls import describe_link

from .cli import App, CliError
from . import about, logsetup
from .config import (LOG_LEVELS, MAX_SEND_DELAY, MAX_SYNC_EVERY, SYNC_AFTER_CHANGE,
                     ConfigError, Preferences,
                     load_accounts, load_preferences, save_preferences)
from .logsetup import register_secret, run_async, wire_trace
from cyletter.core.sync.actions import ActionError
from .viewmodel import (SLOT, EventGuard, LoopThread, MailViewModel, SyncRunner,
                        _human)

_log = logging.getLogger(__name__)

ICON = os.path.join(os.path.dirname(__file__), "icons", "cyletter.png")

LIVE_REFRESH = 1.5      # seconds between list redraws while a sync runs

SAVED_DRAFT = -1        # _compose_dialog: kept in Drafts instead of queued

QUICK_ICON = 32         # pixels, the quick bar icons
# The quick bar under the menu: (label, icon, tooltip, action).
QUICK_BAR = (
    ("New message", "mail-message-new", "Write a new message", "new"),
    ("Reply", "mail-reply-sender", "Reply to the sender", "reply"),
    ("Sync now", "mail-send-receive", "Send waiting mail and fetch new mail", "sync"),
    ("Spam", "mail-mark-junk", "Move the message to the Junk folder", "spam"),
    ("Delete", "edit-delete", "Delete the message", "delete"),
    ("New archive", "document-new", "Create a new local archive", "newlocal"),
)

TRACE_WARNING = (
    "The protocol trace is on (CYLETTER_IMAP_TRACE).\n"
    "Every line exchanged with your mail servers goes to the log file.\n"
    "Passwords and tokens are masked, but folder names and server replies\n"
    "are recorded. Turn it off once you have what you need.")


def _import_aui():
    from manatools.aui.yui import YUI, YUI_ui
    import manatools.aui.yui_common as yui
    return YUI, YUI_ui, yui


class MainWindow:
    def __init__(self, app: App, passphrase: str, archive, vm=None,
                 sync_fn=None, auto_sync=True, older_fn=None):
        YUI, YUI_ui, yui = _import_aui()
        self.yui = yui
        self.app = app
        self.passphrase = passphrase
        self.vm = vm or MailViewModel(archive)
        self.runner = SyncRunner()
        self._sync_fn = sync_fn or self._default_sync
        self._quick_fn = None           # default: App.sync(quick=True)
        self._older_fn = older_fn or self._default_older
        self.auto_sync = auto_sync
        self.search_text = None         # set while the list shows a search
        self._session = None            # (LoopThread, App) the syncs run on
        self.sync_requested = False
        self.sync_full = False          # the requested sync is a full one
        self._sync_prefs = None         # (sync_after_change, sync_every), cached
        self.last_full_sync = time.monotonic()
        self.sync_started = 0.0         # held mail due after this still needs a sync
        self.next_send_at = None        # when the next held message falls due
        self.sync_log = []
        self.temp = TempFiles()
        self.ui = YUI_ui()
        self.factory = self.ui.widgetFactory()
        if not hasattr(self.factory, "createHtmlView"):
            raise CliError("this python-manatools has no YHtmlView; use a "
                           "current main checkout (set PYTHONPATH)")
        self.current_folder = None
        self.current_message = None
        self.current_rendered = None
        self._shown = None              # (folder id, list signature) on screen
        self._live_at = 0.0
        self.ctx_actions = {}           # id(menu item) -> what to call
        self.ctx_root = None            # keeps those menu items alive
        self.ctx_message = None         # message the open context menu is about
        self._build()
        self.schedule_send()

    # -- construction ------------------------------------------------------

    def _build(self):
        yui, f = self.yui, self.factory
        self.ui.app().setApplicationTitle("cyletter")
        if os.path.isfile(ICON):
            self.ui.app().setApplicationIcon(ICON)
        self.dlg = f.createMainDialog()
        root = f.createVBox(self.dlg)

        bar = f.createMenuBar(root)
        file_menu = bar.addMenu("File")
        self.mi_sync = bar.addItem(file_menu, "Sync now", icon_name="mail-send-receive")
        self.mi_report = bar.addItem(file_menu, "Sync report", icon_name="view-list-text")
        self.mi_logdir = bar.addItem(file_menu, "Open log folder", icon_name="folder-open")
        self.mi_addacc = bar.addItem(file_menu, "Add account...", icon_name="list-add")
        self.mi_accounts = bar.addItem(file_menu, "Accounts...",
                                       icon_name="system-users")
        self.mi_prefs = bar.addItem(file_menu, "Preferences...",
                                    icon_name="preferences-system")
        self.mi_quit = bar.addItem(file_menu, "Quit", icon_name="application-exit")
        loc_menu = bar.addMenu("Local")
        self.mi_newlocal = bar.addItem(loc_menu, "New local archive...",
                                       icon_name="folder-new")
        self.mi_newfolder = bar.addItem(loc_menu, "New folder...",
                                        icon_name="folder-new")
        self.mi_rename = bar.addItem(loc_menu, "Rename...", icon_name="edit-rename")
        self.mi_dellocal = bar.addItem(loc_menu, "Delete...", icon_name="edit-delete")
        self.mi_export = bar.addItem(loc_menu, "Export to a file...",
                                     icon_name="document-export")
        self.mi_import = bar.addItem(loc_menu, "Import from a file...",
                                     icon_name="document-import")
        self.mi_attach = bar.addItem(loc_menu, "Open archive file (read-only)...",
                                     icon_name="document-open")
        self.mi_detach = bar.addItem(loc_menu, "Close archive file",
                                     icon_name="document-close")
        msg_menu = bar.addMenu("Message")
        self.mi_window = bar.addItem(msg_menu, "Open in a window",
                                     icon_name="window-new")
        self.mi_unread = bar.addItem(msg_menu, "Mark as unread", icon_name="mail-mark-unread")
        self.mi_read = bar.addItem(msg_menu, "Mark as read", icon_name="mail-mark-read")
        self.mi_flag = bar.addItem(msg_menu, "Flag / unflag", icon_name="mail-mark-important")
        # also here, not only on right-click: reachable from the keyboard
        # and with a python-manatools that has no context menus
        self.mi_search = bar.addItem(msg_menu, "Search all mail...",
                                     icon_name="edit-find")
        self.mi_move = bar.addItem(msg_menu, "Move to...", icon_name="go-jump")
        self.mi_copy = bar.addItem(msg_menu, "Copy to...", icon_name="edit-copy")
        self.mi_spam = bar.addItem(msg_menu, "Mark as spam", icon_name="mail-mark-junk")
        self.mi_delete = bar.addItem(msg_menu, "Delete", icon_name="edit-delete")
        new_menu = bar.addMenu("Compose")
        self.mi_new = bar.addItem(new_menu, "New message", icon_name="mail-message-new")
        self.mi_reply = bar.addItem(new_menu, "Reply", icon_name="mail-reply-sender")
        self.mi_replyall = bar.addItem(new_menu, "Reply to all", icon_name="mail-reply-all")
        self.mi_forward = bar.addItem(new_menu, "Forward", icon_name="mail-forward")
        self.mi_edit = bar.addItem(new_menu, "Edit draft / as new",
                                   icon_name="document-edit")
        self.mi_outbox = bar.addItem(new_menu, "Outbox...", icon_name="mail-queue")
        help_menu = bar.addMenu("Help")
        self.mi_manual = bar.addItem(help_menu, "Manual", icon_name="help-contents")
        self.mi_credits = bar.addItem(help_menu, "Credits...", icon_name="help-about")
        self.mi_about = bar.addItem(help_menu, "About cyletter...", icon_name="help-about")

        # Quick bar: the most used commands as big buttons. Each one does
        # what its menu item does (see `handle`).
        quick = f.createHBox(root)
        self.quick = {}
        for label, icon, tip, action in QUICK_BAR:
            btn = f.createPushButton(quick, label)
            btn.setIcon(icon)
            btn.setHelpText(tip)
            self.quick[btn] = action
        f.createHStretch(quick)

        split = f.createPaned(root, yui.YUIDimension.YD_HORIZ)
        left = f.createVBox(split)
        self.tree = f.createTree(left, "Folders")
        self.tree.setNotify(True)

        right = f.createPaned(split, yui.YUIDimension.YD_VERT)
        top = f.createVBox(right)
        header = yui.YTableHeader()
        header.addColumn("Status")       # N unread, @ attachment, ! flagged
        header.addColumn("Date")
        header.addColumn("From")
        header.addColumn("Subject")
        self.table = f.createTable(top, header, False)
        self.table.setNotify(True)
        # Older python-manatools has no context menus: the Message menu stays.
        self.has_context_menu = (
            hasattr(self.table, "setNotifyContextMenu")
            and hasattr(self.ui.app(), "openContextMenu")
            and hasattr(yui.YEventReason, "ContextMenuActivated"))
        if self.has_context_menu:
            self.table.setNotifyContextMenu(True)
            self.tree.setNotifyContextMenu(True)
        more = f.createHBox(top)
        self.btn_older = f.createPushButton(
            more, "Load %d older messages" % WINDOW)
        self.btn_older.setEnabled(False)
        f.createHStretch(more)

        bottom = f.createVBox(right)
        opts = f.createHBox(bottom)
        self.chk_plain = f.createCheckBox(opts, "Plain text", False)
        self.chk_plain.setNotify(True)
        self.btn_remote = f.createPushButton(opts, "Load remote content")
        self.btn_remote.setEnabled(False)
        self.btn_remote_sender = f.createPushButton(opts, "Always for this sender")
        self.btn_remote_sender.setEnabled(False)
        # says why pictures are missing; the enabled button alone does not
        self.lbl_remote = f.createLabel(opts, "")
        f.createHStretch(opts)
        att_row = f.createHBox(bottom)
        self.cmb_att = f.createComboBox(att_row, "Attachments")
        self.btn_att_save = f.createPushButton(att_row, "Save...")
        self.btn_att_open = f.createPushButton(att_row, "Open")
        for w in (self.cmb_att, self.btn_att_save, self.btn_att_open):
            w.setEnabled(False)
        # Headers and body are two views, two documents: nothing the mail
        # brings (its CSS above all) can reach the header block. The header
        # view never loads remote content and reports no link.
        self.head_view = f.createHtmlView(bottom)
        self.head_view.setStretchable(yui.YUIDimension.YD_VERT, True)
        self.head_view.setWeight(yui.YUIDimension.YD_VERT, 25)
        self.view = f.createHtmlView(bottom)
        self.view.setNotify(True)
        self.view.setStretchable(yui.YUIDimension.YD_VERT, True)
        self.view.setWeight(yui.YUIDimension.YD_VERT, 75)
        self.status = f.createLabel(root, "Ready")

        split.setStretchable(yui.YUIDimension.YD_HORIZ, True)
        split.setStretchable(yui.YUIDimension.YD_VERT, True)
        split.setWeight(yui.YUIDimension.YD_VERT, 100)
        left.setWeight(yui.YUIDimension.YD_HORIZ, 25)
        right.setWeight(yui.YUIDimension.YD_HORIZ, 75)
        top.setWeight(yui.YUIDimension.YD_VERT, 35)
        bottom.setWeight(yui.YUIDimension.YD_VERT, 65)
        self.reload_tree()

    # -- model to widgets --------------------------------------------------

    def reload_tree(self):
        from manatools.aui.yui_common import YTreeItem
        self.tree.deleteAllItems()
        self.tree_items = {}
        self.tree_nodes = {}            # id(tree item) -> FolderNode
        self._tree_keep = []            # keeps those ids from being reused

        def add(node, parent):
            item = YTreeItem(node.label, parent=parent, is_open=True)
            item.setData(node.folder_id)
            self.tree_nodes[id(item)] = node
            self._tree_keep.append(item)
            if node.folder_id is not None:
                self.tree_items[node.folder_id] = item
            for child in node.children:
                add(child, item)
            return item

        for root in self.vm.folder_tree():
            self.tree.addItem(add(root, None))

    def show_search(self, text, keep_message=None):
        """Message > Search all mail: the list shows what matches *text* in
        every folder of the profile until a folder is picked again."""
        rows, truncated = self.vm.search(text)
        self.current_folder, self._shown, self.search_text = None, None, text
        self._fill_list(rows, keep_message)
        self.btn_older.setEnabled(False)
        self.set_status("%d message(s) found for %s%s; pick a folder to leave "
                        "the search" % (len(rows), text, " (more match: add "
                                        "a word)" if truncated else ""))
        if keep_message is None or keep_message not in self._row_ids:
            self.clear_reader()

    def show_folder(self, folder_id, keep_message=None, quiet=False):
        """Fill the list; *quiet* leaves the status line alone."""
        self.current_folder = folder_id
        self.search_text = None
        self._shown = (folder_id, self.vm.list_signature(folder_id))
        rows, truncated = self.vm.messages(folder_id)
        self._fill_list(rows, keep_message)
        older = self.vm.has_older(folder_id) and not self.runner.running
        self.btn_older.setEnabled(older)
        if not quiet:
            self.set_status("%d message(s)%s%s" % (
                len(rows), " (the newest %d; Message > Search all mail finds "
                "older ones)" % len(rows) if truncated else "",
                "; older ones still on the server" if older else ""))
        if keep_message is None:
            self.clear_reader()

    def _fill_list(self, rows, keep_message=None):
        from manatools.aui.yui_common import YTableItem
        self.table.deleteAllItems()
        items = []
        for r in rows:
            item = YTableItem("")
            item.addCells(("N" if r.unread else "") + ("@" if r.attachment else "")
                          + ("!" if r.flagged else ""),
                          r.date, r.sender, r.subject)
            item.setData(r.message_id)
            items.append(item)
        self.table.addItems(items)
        self._row_ids = [r.message_id for r in rows]
        if keep_message is not None:
            for item in items:
                if item.data() == keep_message:
                    self.table.selectItem(item)
                    break

    def _render_large(self, raw, size):
        from cyletter.core.mime import render_message
        rendered, exc = self._run_blocking(
            "Opening a large message (%s)..." % _human(size),
            lambda cancel, log: render_message(raw))
        if exc is not None:             # render_message does not raise; be sure
            raise exc
        return rendered

    def clear_reader(self):
        self.current_message = None
        self.current_rendered = None
        self.head_view.setHtml("")
        self.view.setAllowRemote(False)
        self.view.setHtml("")
        self._remote_state(False)
        self._fill_attachments(None)

    def _load_message(self, message_id):
        size = self.vm.message_size(message_id)
        if size >= self.vm.LARGE_MESSAGE:
            # parsed on another thread behind a small popup: the window
            # keeps answering instead of freezing for the length of it
            return self.vm.open_message(
                message_id, mark_read=True,
                render=lambda raw: self._render_large(raw, size))
        return self.vm.open_message(message_id, mark_read=True)

    def show_message(self, message_id):
        r = self._load_message(message_id)
        self.current_message = message_id
        self.current_rendered = r
        # remote content stays blocked unless the user said "always" for
        # this sender
        self.view.setAllowRemote(self.vm.remote_allowed(r))
        self.view.setCidResolver(lambda cid: r.cids.get(cid))
        self.head_view.setHtml(self.vm.headers_html(r))
        self.view.setHtml(self.vm.body_for_view(r))
        self._remote_state(bool(self.view.remoteContentBlocked()))
        self._fill_attachments(r)

    REMOTE_BLOCKED = "Remote pictures were blocked to protect your privacy."

    def _remote_state(self, blocked):
        """Show whether the message on screen had remote content blocked."""
        self.btn_remote.setEnabled(blocked)
        self.btn_remote_sender.setEnabled(
            blocked and self.current_rendered is not None
            and bool(self.vm.sender_address(self.current_rendered)))
        self.lbl_remote.setText(self.REMOTE_BLOCKED if blocked else "")

    def _fill_attachments(self, rendered):
        from manatools.aui.yui_common import YItem
        self.cmb_att.deleteAllItems()
        atts = rendered.attachments if rendered is not None else []
        labels = self.vm.attachment_labels(rendered) if atts else []
        self.cmb_att.addItems([YItem(lbl) for lbl in labels])
        for w in (self.cmb_att, self.btn_att_save, self.btn_att_open):
            w.setEnabled(bool(atts))

    def _selected_attachment(self, rendered=None, combo=None):
        """The attachment picked in *combo*; the reading pane's by default."""
        if rendered is None:
            rendered, combo = self.current_rendered, self.cmb_att
        if rendered is None or not rendered.attachments:
            return None
        sel = combo.selectedItem()
        labels = self.vm.attachment_labels(rendered)
        idx = labels.index(sel.label()) if sel is not None and sel.label() in labels else 0
        return rendered.attachments[idx]

    def save_attachment(self, att=None):
        att = att or self._selected_attachment()
        if att is None:
            return
        path = self.ui.app().askForSaveFileName(safe_name(att.name), "*",
                                                "Save attachment")
        if not path:
            return
        try:
            save_to(att, path)
            _log.info("attachment saved to %s", path)
            self.set_status("saved %s" % path)
        except OSError as exc:
            self.set_status("cannot save: %s" % exc)

    def open_attachment(self, att=None):
        att = att or self._selected_attachment()
        if att is None:
            return
        if is_risky(att.name) and not self._popup(
                "'%s' can run code or scripts when opened.\n\nOnly open it if "
                "you trust the sender. Open anyway?" % safe_label(att.name, 80),
                "Open anyway"):
            return
        try:
            path = self.temp.write(att)
        except OSError as exc:
            self.set_status("cannot open: %s" % exc)
            return
        _log.info("attachment opened from %s", path)
        if not self._open_file(path):
            self.set_status("no application could open %s" % att.name)

    @staticmethod
    def _open_file(path):
        import subprocess
        try:
            subprocess.Popen(["xdg-open", path], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
            return True
        except OSError:
            return False

    def set_status(self, text):
        self.status.setText(safe_label(text, 500))

    # -- popups ------------------------------------------------------------

    def _popup(self, message, ok="OK", cancel="Cancel", password=False,
               label=None):
        """cancel=None makes an information box with a single button.
        *label* adds an input field (hidden input with *password*).
        Return the entered text (field) / True (confirm) or None."""
        yui, f = self.yui, self.factory
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        for line in str(message).split("\n"):
            f.createLabel(box, safe_label(line, 500))
        if label is None and password:
            label = "Passphrase"
        field = f.createInputField(box, label, password_mode=password) \
            if label is not None else None
        row = f.createHBox(box)
        b_ok = f.createPushButton(row, ok)
        b_cancel = f.createPushButton(row, cancel) if cancel else None
        if field is not None or b_cancel is None:
            # Enter finishes typing in a field and closes an information
            # box. A confirmation keeps no default: Enter must not delete.
            b_ok.setDefault(True)
        result = None
        while True:
            ev = dlg.waitForEvent()
            if ev.eventType() == yui.YEventType.CancelEvent:
                break
            if ev.eventType() == yui.YEventType.WidgetEvent:
                if ev.widget() == b_ok:
                    result = field.value() if field is not None else True
                    break
                if b_cancel is not None and ev.widget() == b_cancel:
                    break
        dlg.destroy()
        return result

    def open_link(self, url):
        info = describe_link(url)
        if not info.openable:
            scheme = str(url).split(":", 1)[0] if ":" in str(url) else "(none)"
            _log.warning("link blocked, scheme %r", scheme[:20])
            self.set_status("link not opened: %s" % (
                info.warnings[-1] if info.warnings else "it cannot be opened safely"))
            return
        text = "Open this link in your browser?\n\n%s\n" % info.shown
        if info.warnings:
            text += "\nWarning:\n" + "\n".join("- " + w for w in info.warnings)
        if self._popup(text, "Open"):
            webbrowser.open(info.url)

    # -- help --------------------------------------------------------------

    def show_manual(self):
        """The manual in a sanitising HTML view; links go through open_link."""
        try:
            html = about.manual_html()
        except OSError as exc:
            self.set_status("manual not found: %s" % exc)
            return
        self._html_dialog(html)

    def _html_dialog(self, html):
        """A scrolling, sanitising HTML view in a popup with a Close button;
        links go through open_link."""
        yui, f = self.yui, self.factory
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        try:
            area = f.createMinSize(box, 640, 480)
        except Exception:               # not every back end sizes popups
            area = box
        view = f.createHtmlView(area, "")
        view.setHtml(html)
        row = f.createHBox(box)
        f.createHStretch(row)
        b_close = f.createPushButton(row, "Close")
        b_close.setDefault(True)
        while True:
            ev = dlg.waitForEvent()
            if ev.eventType() == yui.YEventType.CancelEvent:
                break
            if ev.eventType() != yui.YEventType.WidgetEvent:
                continue
            if ev.widget() == b_close:
                break
            if ev.widget() == view:
                self.open_link(view.lastActivatedUrl())
        dlg.destroy()

    def message_dialog(self, mid=None):
        """Message > Open in a window, or a double click on a list row: the
        message alone in a larger dialog. Same two sanitising views as the
        reading pane, and the same rule for remote content."""
        from manatools.aui.yui_common import YItem
        mid = self.current_message if mid is None else mid
        if mid is None:
            self.set_status("select a message first")
            return
        if mid == self.current_message and self.current_rendered is not None:
            r = self.current_rendered   # on screen already: do not parse twice
        else:
            r = self._load_message(mid)
        yui, f = self.yui, self.factory
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        opts = f.createHBox(box)
        b_remote = f.createPushButton(opts, "Load remote content")
        lbl_remote = f.createLabel(opts, "")
        f.createHStretch(opts)
        cmb = b_save = b_open = None
        if r.attachments:
            att_row = f.createHBox(box)
            cmb = f.createComboBox(att_row, "Attachments")
            cmb.addItems([YItem(lbl) for lbl in self.vm.attachment_labels(r)])
            b_save = f.createPushButton(att_row, "Save...")
            b_open = f.createPushButton(att_row, "Open")
        try:
            area = f.createMinSize(box, 800, 600)
        except Exception:               # not every back end sizes popups
            area = box
        views = f.createVBox(area)
        head = f.createHtmlView(views)
        head.setStretchable(yui.YUIDimension.YD_VERT, True)
        head.setWeight(yui.YUIDimension.YD_VERT, 20)
        view = f.createHtmlView(views)
        view.setNotify(True)
        view.setStretchable(yui.YUIDimension.YD_VERT, True)
        view.setWeight(yui.YUIDimension.YD_VERT, 80)
        view.setAllowRemote(self.vm.remote_allowed(r))
        view.setCidResolver(lambda cid: r.cids.get(cid))
        head.setHtml(self.vm.headers_html(r))
        view.setHtml(self.vm.body_for_view(r))
        blocked = bool(view.remoteContentBlocked())
        b_remote.setEnabled(blocked)
        lbl_remote.setText(self.REMOTE_BLOCKED if blocked else "")
        row = f.createHBox(box)
        compose = {f.createPushButton(row, "Reply"): "reply",
                   f.createPushButton(row, "Reply to all"): "replyall",
                   f.createPushButton(row, "Forward"): "forward"}
        f.createHStretch(row)
        b_close = f.createPushButton(row, "Close")
        b_close.setDefault(True)
        then = None
        while True:
            ev = dlg.waitForEvent()
            if ev.eventType() == yui.YEventType.CancelEvent:
                break
            if ev.eventType() != yui.YEventType.WidgetEvent:
                continue
            w = ev.widget()
            if w == b_close:
                break
            if w in compose:
                then = compose[w]
                break
            if w == b_remote:
                view.setAllowRemote(True)
                b_remote.setEnabled(False)
                lbl_remote.setText("")
            elif w == view:
                self.open_link(view.lastActivatedUrl())
            elif b_save is not None and w == b_save:
                self.save_attachment(self._selected_attachment(r, cmb))
            elif b_open is not None and w == b_open:
                self.open_attachment(self._selected_attachment(r, cmb))
        dlg.destroy()
        if then is not None:            # the compose window replaces this one
            self.act_compose(then, mid)

    def show_sync_report(self):
        """File > Sync report: the whole last run in a view that scrolls,
        with the problems first (a popup of labels cut them off)."""
        if not self.sync_log:
            self.set_status("no sync has run yet")
            return
        self._html_dialog(self.vm.report_html(
            self.sync_log, logsetup.problems(self.sync_log)))

    def show_credits(self):
        self._popup(about.credits_text(), "Close", cancel=None)

    def show_about(self):
        """manatools' About dialog, fed with cyletter's metadata."""
        app = self.ui.app()
        for key, value in about.about_metadata().items():
            try:
                setattr(app, key, value)
            except Exception:           # a back end without that field
                _log.debug("about: cannot set %s", key)
        try:
            from manatools.ui.common import AboutDialog
        except ImportError:
            self._popup("%s %s\n\n%s\n\nLicence: %s" % (
                about.NAME, about.version(), about.DESCRIPTION, about.LICENSE),
                "Close", cancel=None)
            return
        AboutDialog()

    # -- account wizard ----------------------------------------------------

    SIGN_IN_LABELS = (("Password", "password"), ("Google (OAuth2)", "google"),
                      ("Microsoft (OAuth2)", "microsoft"))
    SECURITY_LABELS = (("SSL/TLS", "tls"), ("STARTTLS", "starttls"))

    def act_add_account(self):
        """One screen: address, how to sign in, servers. Tests before saving."""
        from . import accountsetup
        form, error = accountsetup.AccountForm(), ""
        while True:
            form = self._account_dialog(form, error)
            if form is None:
                return
            cfg = accountsetup.to_config(form)         # validated by the dialog
            tokens = None
            if cfg.auth == "oauth2":
                tokens, exc = self._run_blocking(
                    "Waiting for you to sign in in the browser...",
                    lambda cancel, log: self._quiet_app(log)._oauth_signin(
                        cfg, form.oauth_client_secret or None, cancel),
                    cancellable=True)
                if exc is not None:
                    error = "sign-in failed: %s" % exc
                    continue
            _caps, exc = self._run_blocking(
                "Testing the connection to %s..." % cfg.host,
                lambda cancel, log: run_async(self._quiet_app(log).check_account(
                    cfg, form.password, tokens)))
            if exc is not None:
                error = "connection test failed: %s" % exc
                continue
            _log.info("connection test to %s passed", cfg.host)
            try:
                self._quiet_app([]).account_add(
                    cfg, form.password or None,
                    (form.oauth_client_secret or "") if cfg.auth == "oauth2" else None,
                    tokens)
            except Exception as exc:
                error = "cannot save the account: %s" % exc
                continue
            self.reload_tree()
            self.set_status("account %s added" % cfg.name)
            self.request_sync(full=True)
            return

    # -- accounts: new password, sign in again, remove --------------------

    def accounts_dialog(self):
        """File > Accounts...: pick an account, then act on it."""
        from manatools.aui.yui_common import YItem
        yui, f = self.yui, self.factory
        if self.runner.running:
            self.set_status("a sync is running; try again when it finishes")
            return
        accounts = self._accounts()
        if not accounts:
            self.set_status("no account yet: File > Add account...")
            return
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        f.createLabel(box, "Accounts")
        combo = f.createComboBox(box, "Account")

        def fill():
            combo.deleteAllItems()
            combo.addItems([YItem(self._account_label(a)) for a in accounts])
        fill()
        note = f.createLabel(box, "")
        row = f.createHBox(box)
        b_pw = f.createPushButton(row, "Change password...")
        b_sign = f.createPushButton(row, "Sign in again")
        b_remove = f.createPushButton(row, "Remove...")
        f.createHStretch(row)
        b_close = f.createPushButton(row, "Close")
        actions = {b_pw: self.change_password, b_sign: self.sign_in_again,
                   b_remove: self.remove_account}
        while True:
            ev = dlg.waitForEvent()
            if ev.eventType() == yui.YEventType.CancelEvent:
                break
            if ev.eventType() != yui.YEventType.WidgetEvent:
                continue
            w = ev.widget()
            if w == b_close:
                break
            if w in actions:
                item = combo.selectedItem()
                chosen = [a for a in accounts
                          if item is not None
                          and self._account_label(a) == item.label()]
                if not chosen:
                    continue
                said = actions[w](chosen[0])
                if said:
                    note.setText(safe_label(said, 300))
                    self.set_status(said)
                accounts = self._accounts()
                if not accounts:
                    break
                if w == b_remove:
                    fill()
        dlg.destroy()
        # a kept connection is signed in as the account was before
        self.drop_connections()

    def _accounts(self):
        try:
            return load_accounts(self.app.paths.config_file)
        except ConfigError as exc:
            self.set_status("cannot read the accounts: %s" % exc)
            return []

    @staticmethod
    def _account_label(acc) -> str:
        return safe_label("%s  (%s at %s, %s)" % (
            acc.name, acc.username, acc.host,
            "password" if acc.auth == "password"
            else "sign-in with %s" % (acc.oauth_provider or "OAuth2")), 120)

    def change_password(self, acc):
        """Ask for the new password, try it on the server, then store it.
        Returns what to tell the user, or None when they gave up."""
        if acc.auth != "password":
            return "%s has no password here: use Sign in again" % acc.name
        password = self._popup(
            "New password for %s\nIt is tried on %s before it is stored."
            % (acc.name, acc.host), "Save", password=True, label="Password")
        if not password:
            return None
        _done, exc = self._run_blocking(
            "Trying the new password on %s..." % acc.host,
            lambda cancel, log: self._quiet_app(log).account_password(
                acc.name, password))
        if exc is not None:
            return "password not changed: %s" % exc
        self.request_sync(full=True)
        return "password of %s changed" % acc.name

    def sign_in_again(self, acc):
        if acc.auth != "oauth2":
            return "%s signs in with a password: use Change password" % acc.name

        def work(cancel, log):
            app = self._quiet_app(log)
            secret = app.secrets.get("oauthsecret:" + acc.name) or ""
            app._save_oauth(acc, app._oauth_signin(acc, secret, cancel), secret)
        _done, exc = self._run_blocking(
            "Waiting for you to sign in in the browser...", work, cancellable=True)
        if exc is not None:
            return "sign-in failed: %s" % exc
        self.request_sync(full=True)
        return "signed in to %s again" % acc.name

    def remove_account(self, acc):
        app = self._quiet_app([])
        try:
            unsent = app.account_unsent(acc.name)
        except Exception as exc:
            return "cannot remove %s: %s" % (acc.name, exc)
        text = ("Remove the account %s?\n"
                "Its settings, its stored password and the copy of its mail "
                "kept here are deleted.\n"
                "The mail on the server is not touched." % acc.name)
        if unsent:
            text += ("\n%d message(s) in the outbox were not sent yet and "
                     "are lost." % unsent)
        if not self._popup(text, "Remove"):
            return None
        try:
            app.account_remove(acc.name, force=True)
        except Exception as exc:
            _log.warning("account not removed: %s", type(exc).__name__)
            return "cannot remove %s: %s" % (acc.name, exc)
        self.reload_tree()
        if self.current_folder not in self.tree_items:     # it showed that account
            self.current_folder, self._shown = None, None
            self.table.deleteAllItems()
            self.clear_reader()
        self.schedule_send()
        return "account %s removed" % acc.name

    # -- local archives ----------------------------------------------------

    def selected_node(self):
        """The view-model node of the selected tree row, or None."""
        sel = self.tree.selectedItem()
        return self.tree_nodes.get(id(sel)) if sel is not None else None

    def _not_an_account_name(self, name):
        if any(a.name.casefold() == name.casefold()
               for a in load_accounts(self.app.paths.config_file)):
            raise CliError("an account already has this name")

    def _forget_folder(self):
        """The folder on screen is gone: empty the list and the reader."""
        self.current_folder = None
        self._shown = None
        self.table.deleteAllItems()
        self.btn_older.setEnabled(False)
        self.clear_reader()

    def _reselect(self):
        """Redraw the tree and select the folder on screen again."""
        self.reload_tree()
        if self.current_folder in self.tree_items:
            self.tree.selectItem(self.tree_items[self.current_folder])

    def act_rename_local(self):
        node = self.selected_node()
        try:
            old = self.vm.node_name(node)
        except Exception as exc:
            self.set_status(str(exc))
            return
        name = self._popup("New name for %s\n(letters, digits, spaces and - _ .)"
                           % old, "Rename", label="Name")
        if name is None:
            return
        try:
            if node.folder_id is None:
                self._not_an_account_name(name)
            self.vm.rename_node(node, name)
        except Exception as exc:
            self.set_status("cannot rename: %s" % exc)
            return
        self._reselect()
        self.set_status("%s renamed to %s" % (old, name))

    def act_delete_local(self):
        """Delete a local archive or folder after showing what goes with it."""
        node = self.selected_node()
        try:
            name = self.vm.node_name(node)
            folders, messages = self.vm.node_contents(node)
        except Exception as exc:
            self.set_status(str(exc))
            return
        if node.folder_id is None:
            what = "the local archive %s with its %d folder(s)" % (name, folders)
        elif folders > 1:
            what = "the folder %s with its %d subfolder(s)" % (name, folders - 1)
        else:
            what = "the folder %s" % name
        if not self._popup("Delete %s and %d message(s)?\nThis mail is only "
                           "here: it cannot be brought back." % (what, messages),
                           "Delete"):
            return
        gone = self.current_folder in self.vm.node_folder_ids(node)
        try:
            self.vm.delete_node(node)
        except Exception as exc:
            self.set_status("cannot delete: %s" % exc)
            return
        _log.info("local %s deleted: %d message(s)",
                  "archive" if node.folder_id is None else "folder", messages)
        if gone:
            self._forget_folder()
        self._reselect()
        self.set_status("%s deleted, %d message(s) removed" % (name, messages))

    def act_attach_archive(self):
        """Show an archive file in the tree, read-only, until it is closed
        or cyletter quits. Nothing is copied into the profile."""
        path = self.ui.app().askForExistingFile("", "*.cyletter", "Open archive file")
        if not path:
            return
        pw = self._popup("Passphrase of the archive file", "Open", password=True)
        if pw is None:
            return
        register_secret(pw)
        try:
            self.vm.attach(path, pw)
        except Exception as exc:
            _log.warning("archive file not opened: %s", type(exc).__name__)
            self.set_status("cannot open the archive file: %s" % exc)
            return
        self._reselect()
        self.set_status("%s opened read-only" % path)

    def act_detach_archive(self):
        node = self.selected_node()
        if node is None or not node.slot:
            self.set_status("select an opened archive file first")
            return
        if self.current_folder is not None and \
                self.current_folder // SLOT == node.slot:
            self._forget_folder()
        self.vm.detach(node.slot)
        self._reselect()
        self.set_status("archive file closed")

    def open_tree_menu(self):
        """Right-click on a tree row: what can be done with that node."""
        from manatools.aui.yui_common import YMenuItem
        node = self.selected_node()
        root = YMenuItem("folders", is_menu=True)
        actions = {}

        def add(label, icon, fn):
            actions[id(root.addItem(label, icon_name=icon))] = fn
        if node is not None and node.slot:
            add("Close archive file", "document-close", self.act_detach_archive)
        elif node is not None and node.kind == "local":
            add("New folder...", "folder-new", self.act_new_local_folder)
            add("Rename...", "edit-rename", self.act_rename_local)
            if node.folder_id is None:
                add("Export to a file...", "document-export",
                    self.act_export_local_archive)
            add("Delete...", "edit-delete", self.act_delete_local)
        else:
            add("New local archive...", "folder-new", self.act_new_local_archive)
            add("Import from a file...", "document-import",
                self.act_import_local_archive)
            add("Open archive file (read-only)...", "document-open",
                self.act_attach_archive)
        self.ctx_root, self.ctx_actions, self.ctx_message = root, actions, None
        if not self.ui.app().openContextMenu(root):
            self.ctx_actions = {}

    def act_new_local_archive(self):
        name = self._popup("Name of the new local archive\n"
                           "(letters, digits, spaces and - _ .)", "Create",
                           label="Name")
        if name is None:
            return
        try:
            self._not_an_account_name(name)
            self.vm.create_local_archive(name)
        except Exception as exc:
            self.set_status("cannot create the local archive: %s" % exc)
            return
        _log.info("local archive created")
        self.reload_tree()
        self.set_status("local archive %s created" % name)

    def act_new_local_folder(self):
        node = self.selected_node()
        if self.vm.local_archive_name(node) is None:
            self.set_status("select a local archive or one of its folders first")
            return
        name = self._popup("Name of the new folder\n"
                           "(letters, digits, spaces and - _ .)", "Create",
                           label="Name")
        if name is None:
            return
        try:
            fid = self.vm.add_local_folder(node, name)
        except Exception as exc:
            self.set_status("cannot create the folder: %s" % exc)
            return
        self.reload_tree()
        if fid in self.tree_items:
            self.tree.selectItem(self.tree_items[fid])
        self.show_folder(fid)
        self.set_status("folder %s created" % name)

    def act_export_local_archive(self):
        """Write the selected local archive to a new file with its own
        passphrase, asked twice; there is no unencrypted export."""
        from cyletter.core.store import local
        name = self.vm.local_archive_name(self.selected_node())
        if name is None:
            self.set_status("select a local archive or one of its folders first")
            return
        path = self.ui.app().askForSaveFileName(name + ".cyletter", "*.cyletter",
                                                "Export local archive")
        if not path:
            return
        note = ""
        while True:
            pw = self._popup(
                "Passphrase for the exported archive (at least %d characters).\n"
                "It is not stored anywhere: without it the file cannot be "
                "opened.%s" % (local.MIN_PASSPHRASE, note),
                "Next", password=True)
            if pw is None:
                return
            register_secret(pw)
            try:
                local.check_passphrase(pw, name)
            except local.WeakPassphrase as exc:
                note = "\n\n%s" % exc
                continue
            again = self._popup("Repeat the passphrase", "Export", password=True)
            if again is None:
                return
            if again == pw:
                break
            note = "\n\nThe passphrases differ."
        done, exc = self._run_blocking(
            "Exporting %s..." % name,
            lambda cancel, log: self._quiet_app(log).local_export(name, path, pw))
        if exc is not None:
            self.set_status("export failed: %s" % exc)
            return
        self.set_status("exported %d message(s) in %d folder(s) to %s" % (
            done.messages, done.folders, done.path))

    def act_import_local_archive(self):
        """Add the local archive(s) of an exported file; a name already in
        use here is asked again instead of failing."""
        from cyletter.core.store import local
        path = self.ui.app().askForExistingFile("", "*.cyletter",
                                                "Import local archive")
        if not path:
            return
        pw = self._popup("Passphrase of the archive file", "Import", password=True)
        if pw is None:
            return
        register_secret(pw)
        name = None
        while True:
            done, exc = self._run_blocking(
                "Importing...",
                lambda cancel, log: self._quiet_app(log).local_import(path, name, pw))
            if not isinstance(exc, local.NameTaken):
                break
            name = self._popup("%s\nName to give the imported archive\n"
                               "(letters, digits, spaces and - _ .)" % exc,
                               "Import", label="Name")
            if name is None:
                return
        if exc is not None:
            self.set_status("import failed: %s" % exc)
            return
        self.reload_tree()
        self.set_status("imported %s: %d message(s) in %d folder(s)" % (
            ", ".join(d.path for d in done), sum(d.messages for d in done),
            sum(d.folders for d in done)))

    def _account_dialog(self, form, error=""):
        """Show the setup form; return a validated AccountForm or None."""
        from manatools.aui.yui_common import YItem
        from . import accountsetup
        from .config import ConfigError
        yui, f = self.yui, self.factory
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        f.createLabel(box, "Add a mail account")
        email = f.createInputField(box, "E-mail address")
        email.setValue(form.email)
        display = f.createInputField(box, "Your name (shown to recipients)")
        display.setValue(form.display_name)
        sign = f.createComboBox(box, "Sign in with")
        sign.addItems([YItem(lbl, selected=(val == form.sign_in))
                       for lbl, val in self.SIGN_IN_LABELS])
        password = f.createInputField(box, "Password", password_mode=True)
        password.setValue(form.password)
        username = f.createInputField(box, "User name (only if it is not the "
                                           "address)")
        username.setValue(form.username)
        client_id = f.createInputField(box, "OAuth client id (Google/Microsoft "
                                            "only)")
        client_id.setValue(form.oauth_client_id)
        client_secret = f.createInputField(box, "OAuth client secret (Google/"
                                                "Microsoft, if any)",
                                           password_mode=True)
        client_secret.setValue(form.oauth_client_secret)
        imap_host = f.createInputField(box, "IMAP server")
        imap_host.setValue(form.imap_host)
        imap_port = f.createIntField(box, "IMAP port", 1, 65535, form.imap_port)
        imap_sec = f.createComboBox(box, "IMAP security")
        imap_sec.addItems([YItem(lbl, selected=(val == form.imap_security))
                           for lbl, val in self.SECURITY_LABELS])
        smtp_host = f.createInputField(box, "SMTP server")
        smtp_host.setValue(form.smtp_host)
        smtp_port = f.createIntField(box, "SMTP port", 1, 65535, form.smtp_port)
        smtp_sec = f.createComboBox(box, "SMTP security")
        smtp_sec.addItems([YItem(lbl, selected=(val == form.smtp_security))
                           for lbl, val in self.SECURITY_LABELS])
        err = f.createLabel(box, safe_label(error, 300) if error else "")
        row = f.createHBox(box)
        # "guess": nothing is looked up, the names come from the address
        b_detect = f.createPushButton(row, "Guess servers")
        f.createHStretch(row)
        b_add = f.createPushButton(row, "Add")
        b_cancel = f.createPushButton(row, "Cancel")

        def sel(combo, labels):
            item = combo.selectedItem()
            return labels.get(item.label()) if item is not None else None

        def read():
            return accountsetup.AccountForm(
                email=email.value().strip(), display_name=display.value().strip(),
                sign_in=sel(sign, dict(self.SIGN_IN_LABELS)) or "password",
                password=password.value(), username=username.value().strip(),
                oauth_client_id=client_id.value().strip(),
                oauth_client_secret=client_secret.value(),
                imap_host=imap_host.value().strip(), imap_port=imap_port.value(),
                imap_security=sel(imap_sec, dict(self.SECURITY_LABELS)) or "tls",
                smtp_host=smtp_host.value().strip(), smtp_port=smtp_port.value(),
                smtp_security=sel(smtp_sec, dict(self.SECURITY_LABELS))
                or "starttls")

        def show(g):
            sign.setValue(dict((v, l) for l, v in self.SIGN_IN_LABELS)[g.sign_in])
            imap_host.setValue(g.imap_host)
            imap_port.setValue(g.imap_port)
            smtp_host.setValue(g.smtp_host)
            smtp_port.setValue(g.smtp_port)
            security = dict((v, l) for l, v in self.SECURITY_LABELS)
            imap_sec.setValue(security[g.imap_security])
            smtp_sec.setValue(security[g.smtp_security])

        result = None
        while True:
            ev = dlg.waitForEvent()
            if ev.eventType() == yui.YEventType.CancelEvent:
                break
            if ev.eventType() != yui.YEventType.WidgetEvent:
                continue
            w = ev.widget()
            if w == b_cancel:
                break
            if w == b_detect:
                g = accountsetup.guess(email.value())
                if not g.imap_host:
                    err.setText("enter a valid e-mail address first")
                    continue
                show(g)
                err.setText(
                    "Servers of %s filled in; press Add." % g.sign_in.capitalize()
                    if g.sign_in != "password" else
                    "Guessed from the address, not looked up: check the "
                    "servers, then press Add.")
            elif w == b_add:
                cur = read()
                try:
                    accountsetup.to_config(cur)
                except ConfigError as exc:
                    err.setText(safe_label(str(exc), 300))
                    continue
                result = cur
                break
        dlg.destroy()
        return result

    def _run_blocking(self, message, fn, cancellable=False):
        """Run ``fn(cancel_event, log)`` in a thread behind a waiting popup.
        Returns ``(result, error)``; the log lines (e.g. the sign-in URL) are
        shown in the popup as they appear."""
        yui, f = self.yui, self.factory
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        f.createLabel(box, safe_label(message, 300))
        shown = f.createLabel(box, "")
        b_cancel = f.createPushButton(f.createHBox(box), "Cancel")
        b_cancel.setEnabled(cancellable)
        out, log, cancel = {}, [], threading.Event()

        def work():
            try:
                out["result"] = fn(cancel, log)
            except BaseException as exc:      # shown to the user, never lost
                _log.exception("%s failed", message)
                out["error"] = exc
        t = threading.Thread(target=work, daemon=True)
        t.start()
        last = 0
        while t.is_alive():
            ev = dlg.waitForEvent(200)
            if ev.eventType() == yui.YEventType.CancelEvent or (
                    ev.eventType() == yui.YEventType.WidgetEvent
                    and ev.widget() == b_cancel and cancellable):
                cancel.set()
            if len(log) != last:
                last = len(log)
                shown.setText(safe_label(log[-1], 500))
        t.join()
        dlg.destroy()
        return out.get("result"), out.get("error")

    # -- sync --------------------------------------------------------------

    def _quiet_app(self, log):
        """An App that never prompts on the terminal and logs into *log*."""
        return App(self.app.paths, self.app.secrets,
                   prompt=lambda _p: self.passphrase,
                   out=lambda *a: log.append(" ".join(str(x) for x in a)),
                   opener=self.app.opener)

    def _sync_session(self):
        """``(loop thread, App)`` that every sync of this window runs on:
        one event loop and one App for the window's life, so the IMAP
        connections are kept between syncs (`App.keep_connections`)."""
        if self._session is None:
            app = self._quiet_app([])
            app.keep_connections = True
            self._session = (LoopThread(), app)
        return self._session

    def _default_sync(self):
        loop, app = self._sync_session()
        loop.run(app.sync())

    def _default_quick_sync(self):
        loop, app = self._sync_session()
        loop.run(app.sync(quick=True))

    def _default_older(self, folder_id):
        loop, app = self._sync_session()
        return "%d older message(s) downloaded" % loop.run(app.fetch_older(folder_id))

    def drop_connections(self, close=False):
        """Log out of the kept IMAP connections: an account changed or went
        away, or (*close*) the window is closing."""
        if self._session is None:
            return
        loop, app = self._session
        try:
            loop.run(app.close_connections(), timeout=5)
        except Exception as exc:        # leaving anyway
            _log.info("kept connections not closed cleanly: %s", type(exc).__name__)
        if close:
            loop.close()
            self._session = None

    def _reported(self, fn, keep=True):
        """Run *fn* (on the worker thread) and keep what it logged for
        File > Sync report. *keep* False (loading older mail) only adds the
        problems of this run, so the report of the last sync is not lost."""
        with logsetup.capture() as lines:
            try:
                return fn()
            finally:
                if keep:
                    self.sync_log = list(lines)
                else:
                    self.sync_log = self.sync_log + logsetup.problems(list(lines))

    def open_log_folder(self):
        where = logsetup.log_file()
        folder = where.parent if where is not None else self.app.paths.log_dir
        if not folder.is_dir():
            self.set_status("no log folder yet")
        elif not self._open_file(str(folder)):
            self.set_status("no application could open %s" % folder)

    def load_older(self):
        """Download the next WINDOW older messages of the folder shown."""
        fid = self.current_folder
        if fid is None or not self.vm.has_older(fid):
            return
        if not self.runner.start(lambda: self._reported(lambda: self._older_fn(fid),
                                                        keep=False),
                                 status="downloading older messages..."):
            self.set_status("a sync is running; try again when it finishes")
            return
        self.btn_older.setEnabled(False)
        self.set_status(self.runner.status)

    def after_change(self, text, then=None):
        """A local action was queued: refresh the list and ask for a sync.
        *then*: the message to open now that the one being read is gone, so
        a keyboard user does not start from the top of the list again."""
        if self.current_folder is not None:
            self.show_folder(self.current_folder,
                             keep_message=then or self.current_message)
        elif self.search_text is not None:
            self.show_search(self.search_text,
                             keep_message=then or self.current_message)
        if then is not None and then in getattr(self, "_row_ids", []):
            self.show_message(then)
        self.set_status("%s; %d change(s) waiting for sync" % (
            text, self.vm.pending_changes()))
        mode = self.sync_prefs()[0]
        if mode != "manual":            # "manual": they go with the next sync
            self.request_sync(full=(mode == "all"))

    def act_on_message(self, verb, mid=None, folder_id=None):
        """Apply *verb* to message *mid* (default: the one being read).

        move and copy need *folder_id*, the destination."""
        if mid is None:
            mid = self.current_message
        if mid is None:
            self.set_status("select a message first")
            return
        _log.info("message %d: %s", mid, verb)
        if verb != "copy" and self.vm.is_read_only(mid):
            self.set_status("this archive file is open read-only")
            return
        try:
            if verb == "unread":
                self.vm.set_read(mid, False)
            elif verb == "read":
                self.vm.set_read(mid, True)
            elif verb == "flag":
                self.vm.toggle_flagged(mid)
            elif verb == "delete":
                # asked only when there is no way back: a message that goes
                # to the Trash can be taken out of it again
                if self.vm.delete_is_final(mid) and not self._popup(
                        "Delete this message for good?\n"
                        "It cannot be brought back.", "Delete"):
                    return
                after = self._row_after(mid)
                outcome = self.vm.delete(mid)
                self._forget(mid)
                return self.after_change(
                    "message moved to Trash" if outcome == "trashed"
                    else "message deleted", then=after)
            elif verb == "spam":
                after = self._row_after(mid)
                self.vm.mark_spam(mid)
                self._forget(mid)
                self._reselect()
                return self.after_change("message moved to Junk", then=after)
            elif verb == "move":
                off_server = self.vm.move_removes_from_server(mid, folder_id)
                if off_server and not self._popup(
                        "Move this message into the local archive?\n"
                        "It is removed from the server at the next sync (it "
                        "goes to the\nserver's Trash when the account has "
                        "one). The only copy you keep is the local one.",
                        "Move"):
                    return
                after = self._row_after(mid)
                outcome = self.vm.move(mid, folder_id, remove_from_server=off_server)
                self._forget(mid)
                self._reselect()
                return self.after_change(
                    "message moved" if not off_server else
                    "message moved; server copy %s" % outcome, then=after)
            elif verb == "copy":
                outcome = self.vm.copy(mid, folder_id)
                if outcome == "copied":         # a local folder grew: new count
                    self._reselect()
                return self.after_change("message copied" if outcome == "copied"
                                         else "copy queued")
        except Exception as exc:        # ActionError and friends: show, keep running
            _log.warning("message %d: %s failed: %s", mid, verb, exc)
            self.set_status("action failed: %s" % exc)
            return
        self.after_change("updated")

    def move_or_copy(self, verb):
        """Message > Move to... / Copy to...: pick the folder in a popup."""
        mid = self.current_message
        if mid is None:
            self.set_status("select a message first")
            return
        targets = self.vm.folder_targets(mid, verb)
        if not targets:
            self.set_status("there is no folder this message can be %s to"
                            % ("moved" if verb == "move" else "copied"))
            return
        fid = self.choose_folder(
            "Move the message to" if verb == "move" else "Copy the message to",
            "Move" if verb == "move" else "Copy", targets)
        if fid is not None:
            self.act_on_message(verb, mid, fid)

    def choose_folder(self, title, ok, targets):
        """Popup with one of *targets* (``[(folder_id, label)]``, labels
        already safe) to pick; returns the folder id or None."""
        from manatools.aui.yui_common import YItem
        yui, f = self.yui, self.factory
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        combo = f.createComboBox(box, title)
        # a combo shows text as it is: undo the doubling made for menus
        labels = [label.replace("&&", "&") for _fid, label in targets]
        combo.addItems([YItem(label) for label in labels])
        row = f.createHBox(box)
        b_ok = f.createPushButton(row, ok)
        b_cancel = f.createPushButton(row, "Cancel")
        b_ok.setDefault(True)
        chosen = None
        while True:
            ev = dlg.waitForEvent()
            if ev.eventType() == yui.YEventType.CancelEvent:
                break
            if ev.eventType() != yui.YEventType.WidgetEvent:
                continue
            if ev.widget() == b_cancel:
                break
            if ev.widget() == b_ok:
                item = combo.selectedItem()
                if item is not None and item.label() in labels:
                    chosen = targets[labels.index(item.label())][0]
                break
        dlg.destroy()
        return chosen

    def _forget(self, mid):
        """*mid* left the folder on screen: empty the reader if it showed it."""
        if mid == self.current_message:
            self.clear_reader()

    def _row_after(self, mid):
        """The message to go on with when *mid*, the one being read, leaves
        the list: the next row, or the previous one at the end. None when
        *mid* is not the open message (the reader then stays as it is)."""
        ids = getattr(self, "_row_ids", [])
        if mid != self.current_message or mid not in ids or len(ids) < 2:
            return None
        i = ids.index(mid)
        return ids[i + 1] if i + 1 < len(ids) else ids[i - 1]

    def open_message_menu(self):
        """Right-click on a list row: Open in a window, Reply to, Move to,
        Copy to, Edit, Delete."""
        from manatools.aui.yui_common import YMenuItem
        sel = self.table.selectedItem()
        mid = sel.data() if sel is not None else None
        if mid is None:
            return
        root = YMenuItem("message", is_menu=True)
        actions = {}
        actions[id(root.addItem("Open in a window", icon_name="window-new"))] = \
            lambda: self.message_dialog(mid)
        sub = root.addMenu("Reply to", icon_name="mail-reply-sender")
        to_list = bool(self.vm.list_address(mid))
        for kind, label, icon, usable in (
                ("reply", "Sender", "mail-reply-sender", True),
                ("replyall", "All", "mail-reply-all", True),
                ("replylist", "Mailing list", "mail-reply-list", to_list)):
            item = sub.addItem(label, icon_name=icon)
            if usable:
                actions[id(item)] = lambda kind=kind: self.act_compose(kind, mid)
            else:           # not list mail, or the list takes no posts
                item.setEnabled(False)
        for verb, label, icon in (("move", "Move to", "go-jump"),
                                  ("copy", "Copy to", "edit-copy")):
            sub = root.addMenu(label, icon_name=icon)
            targets = self.vm.folder_targets(mid, verb)
            for fid, path in targets:
                actions[id(sub.addItem(path))] = \
                    lambda verb=verb, fid=fid: self.act_on_message(verb, mid, fid)
            if not targets:
                sub.addItem("(no other folder)").setEnabled(False)
        edit = "Edit draft" if self.vm.is_draft(mid) else "Edit as new"
        actions[id(root.addItem(edit, icon_name="document-edit"))] = \
            lambda: self.act_compose("edit", mid)
        root.addSeparator()
        actions[id(root.addItem("Mark as spam", icon_name="mail-mark-junk"))] = \
            lambda: self.act_on_message("spam", mid)
        actions[id(root.addItem("Delete", icon_name="edit-delete"))] = \
            lambda: self.act_on_message("delete", mid)
        self.ctx_root, self.ctx_actions, self.ctx_message = root, actions, mid
        if not self.ui.app().openContextMenu(root):
            self.ctx_actions = {}

    def context_pick(self, item):
        """A context menu entry was picked; False if it is not one of ours."""
        picked = self.ctx_actions.get(id(item))
        self.ctx_root, self.ctx_actions, self.ctx_message = None, {}, None
        if picked is None:
            return False
        picked()
        return True

    # -- composing ---------------------------------------------------------

    def sending_accounts(self):
        return [a for a in self._accounts() if a.can_send]

    def sending_account(self):
        """Config of the account owning the current folder, else the first
        account that can send; None when nothing can send."""
        accounts = self.sending_accounts()
        if not accounts:
            return None
        if self.current_folder is not None and \
                not self.vm.is_read_only(self.current_folder):
            info = self.vm.archive.folder_info(self.current_folder)
            if info is not None:
                names = {aid: name for aid, name, _k in self.vm.archive.accounts()}
                for a in accounts:
                    if a.name == names.get(info["account_id"]):
                        return a
        return accounts[0]

    def act_compose(self, kind, mid=None):
        """Open the compose window; *mid* is the message replied to, forwarded
        or edited (default: the one being read)."""
        if mid is None:
            mid = self.current_message
        acc = self.sending_account()
        if acc is None:
            self.set_status(
                "no account can send yet: one needs your address and an SMTP "
                "server (cyletter account edit NAME --email ... --smtp-host ...)")
            return
        if kind != "new" and mid is None:
            self.set_status("select a message first")
            return
        try:
            draft = self.vm.prepare_draft(kind, acc, mid)
        except (ComposeError, ActionError) as exc:  # hostile or odd original
            self.set_status("cannot prepare the message: %s" % exc)
            return
        delay = self._compose_dialog(draft, acc.name)
        if delay is None:
            return
        if kind == "edit" and self.vm.is_draft(mid) and not self.vm.is_read_only(mid):
            # sent or saved again: do not leave the old copy behind
            try:
                self.vm.delete(mid)
                self._forget(mid)
                if self.current_folder is not None:
                    self.show_folder(self.current_folder,
                                     keep_message=self.current_message)
            except ActionError as exc:
                _log.warning("old draft %d not removed: %s", mid, exc)
        if delay == SAVED_DRAFT:
            return self.after_change("draft saved")
        if delay:
            self.set_status("held for %s before sending; Compose > Outbox cancels "
                            "it" % describe_wait(delay))
            self.schedule_send()
        else:
            self.set_status("queued for sending; %s" % self.vm.outbox_summary())
            # mail goes out at once whatever the preference says about changes
            self.request_sync(full=(self.sync_prefs()[0] == "all"))

    def preferences(self) -> Preferences:
        try:
            return load_preferences(self.app.paths.config_file)
        except ConfigError as exc:
            _log.warning("preferences ignored: %s", exc)
            self.set_status("preferences ignored: %s" % exc)
            return Preferences()

    def _compose_dialog(self, draft, account_name):
        """Edit *draft* in a popup; queue it on Send. Returns the seconds the
        message is held (0 = send at once), SAVED_DRAFT when it went to the
        Drafts folder instead, or None when it was dropped."""
        yui, f = self.yui, self.factory
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        from manatools.aui.yui_common import YItem
        # With more than one account that can send, the sender is chosen
        # here; the account of the folder on screen is the one offered.
        senders = [a for a in self.sending_accounts()]
        from_labels = [safe_label("%s  (%s)" % (a.sender_address(), a.name), 120)
                       for a in senders]
        cmb_from = None
        if len(senders) > 1 and any(a.name == account_name for a in senders):
            cmb_from = f.createComboBox(box, "From")
            cmb_from.addItems([YItem(label, selected=(a.name == account_name))
                               for a, label in zip(senders, from_labels)])
        else:
            f.createLabel(box, safe_label("From: %s" % draft.from_addr))
        to = f.createInputField(box, "To")
        to.setValue(", ".join(draft.to))
        cc = f.createInputField(box, "Cc")
        cc.setValue(", ".join(draft.cc))
        bcc = f.createInputField(box, "Bcc")
        bcc.setValue(", ".join(draft.bcc))
        subject = f.createInputField(box, "Subject")
        subject.setValue(draft.subject)
        body = f.createMultiLineEdit(box, "Message")
        body.setValue(draft.body)
        body.setStretchable(yui.YUIDimension.YD_VERT, True)
        def attachment_names():
            # names come from the user's files or from a stored draft
            return [safe_label("%s (%s)" % (a[0], _human(len(a[1]))), 100)
                    for a in draft.attachments]

        def attached():
            return safe_label("Attachments: " + (", ".join(attachment_names())
                                                 or "none"), 300)
        attach_label = f.createLabel(box, attached())
        prefs = self.preferences()
        delay_row = f.createHBox(box)
        chk_delay = f.createCheckBox(delay_row, "Hold before sending",
                                     prefs.delay_send)
        delay_secs = f.createIntField(delay_row, "Hold for (seconds)", 0, MAX_SEND_DELAY,
                                      prefs.send_delay)
        f.createHStretch(delay_row)
        error = f.createLabel(box, "")
        row = f.createHBox(box)
        b_attach = f.createPushButton(row, "Attach...")
        b_detach = f.createPushButton(row, "Remove attachment...")
        b_detach.setEnabled(bool(draft.attachments))
        f.createHStretch(row)
        b_draft = f.createPushButton(row, "Save draft")
        b_send = f.createPushButton(row, "Send")
        b_cancel = f.createPushButton(row, "Cancel")

        def split(text):
            return [p.strip() for p in text.split(",") if p.strip()]

        def read_fields():
            """Fill *draft* from the fields; returns the sending account's name."""
            draft.to, draft.cc, draft.bcc = (
                split(to.value()), split(cc.value()), split(bcc.value()))
            draft.subject, draft.body = subject.value(), body.value()
            item = cmb_from.selectedItem() if cmb_from is not None else None
            if item is not None and item.label() in from_labels:
                sender = senders[from_labels.index(item.label())]
                draft.from_addr = sender.sender_address()
                return sender.name
            return account_name

        def typed():
            return (to.value(), cc.value(), bcc.value(), subject.value(),
                    body.value(), len(draft.attachments))
        opened_with = typed()

        def may_close():
            """Cancel, Esc and closing the window drop the text: asked first
            when something was typed or attached since the window opened."""
            return typed() == opened_with or bool(self._popup(
                "Discard this message?\nWhat you wrote is lost.",
                "Discard", "Keep editing"))

        queued = None
        while True:
            ev = dlg.waitForEvent()
            if ev.eventType() == yui.YEventType.CancelEvent:
                if may_close():
                    break
                continue
            if ev.eventType() != yui.YEventType.WidgetEvent:
                continue
            w = ev.widget()
            if w == b_cancel:
                if may_close():
                    break
                continue
            if w == b_attach:
                path = self.ui.app().askForExistingFile("", "*", "Attach file")
                if path:
                    try:
                        with open(path, "rb") as fh:
                            draft.attachments.append(
                                (os.path.basename(path), fh.read(), None))
                    except OSError as exc:
                        error.setText("cannot read file: %s" % exc)
                        continue
                    attach_label.setText(attached())
                    b_detach.setEnabled(True)
            elif w == b_detach:
                names = attachment_names()
                which = 0 if len(names) == 1 else self.choose_folder(
                    "Remove which attachment", "Remove", list(enumerate(names)))
                if which is not None and names:
                    del draft.attachments[which]
                    attach_label.setText(attached())
                    b_detach.setEnabled(bool(draft.attachments))
            elif w == b_draft:
                account_name = read_fields()
                try:
                    self.vm.save_draft(draft, account_name)
                except (ComposeError, ActionError) as exc:
                    error.setText("cannot save the draft: %s" % exc)
                    continue
                queued = SAVED_DRAFT
                break
            elif w == b_send:
                account_name = read_fields()
                delay = 0
                if chk_delay.value() == yui.YCheckBoxState.YCheckBox_on:
                    delay = max(0, min(int(delay_secs.value()), MAX_SEND_DELAY))
                try:
                    self.vm.queue_draft(draft, account_name, delay)
                except ComposeError as exc:
                    error.setText("cannot send: %s" % exc)
                    continue
                queued = delay
                break
        dlg.destroy()
        return queued

    SYNC_AFTER_LABELS = (
        ("changed", "Sync the changed folders and the inbox"),
        ("all", "Sync all folders of all accounts"),
        ("manual", "Wait for the next sync"),
    )
    assert tuple(v for v, _l in SYNC_AFTER_LABELS) == SYNC_AFTER_CHANGE

    def preferences_dialog(self):
        yui, f = self.yui, self.factory
        prefs = self.preferences()
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        f.createLabel(box, "Sending")
        chk = f.createCheckBox(box, "Hold every new message before sending it",
                               prefs.delay_send)
        secs = f.createIntField(box, "Hold for (seconds)", 0, MAX_SEND_DELAY,
                                prefs.send_delay)
        f.createLabel(box, "While a message is held, Compose > Outbox can cancel it.")
        from manatools.aui.yui_common import YItem
        f.createLabel(box, "Sync")
        after = f.createComboBox(box, "After a change to a message (read, flag, "
                                 "move, delete)")
        after.addItems([YItem(label, selected=(value == prefs.sync_after_change))
                        for value, label in self.SYNC_AFTER_LABELS])
        every = f.createIntField(box, "Check all folders for new mail every "
                                 "(minutes, 0 = never)", 0, MAX_SYNC_EVERY,
                                 prefs.sync_every)
        f.createLabel(box, "File > Sync now always syncs everything.")
        f.createLabel(box, "Remote content")
        allowed = len(self.vm._remote_senders())
        chk_forget = f.createCheckBox(
            box, "Forget the %d sender(s) whose remote content is always "
                 "loaded" % allowed, False)
        chk_forget.setEnabled(bool(allowed))
        f.createLabel(box, "Log")
        level = f.createComboBox(box, "Log level")
        level.addItems([YItem(x, selected=(x == prefs.log_level)) for x in LOG_LEVELS])
        error = f.createLabel(box, "")
        row = f.createHBox(box)
        f.createHStretch(row)
        b_ok = f.createPushButton(row, "OK")
        b_cancel = f.createPushButton(row, "Cancel")
        while True:
            ev = dlg.waitForEvent()
            if ev.eventType() == yui.YEventType.CancelEvent:
                break
            if ev.eventType() != yui.YEventType.WidgetEvent:
                continue
            if ev.widget() == b_cancel:
                break
            if ev.widget() == b_ok:
                prefs.delay_send = chk.value() == yui.YCheckBoxState.YCheckBox_on
                prefs.send_delay = int(secs.value())
                item = level.selectedItem()
                if item is not None and item.label() in LOG_LEVELS:
                    prefs.log_level = item.label()
                item = after.selectedItem()
                chosen = {label: value for value, label in self.SYNC_AFTER_LABELS}
                if item is not None and item.label() in chosen:
                    prefs.sync_after_change = chosen[item.label()]
                prefs.sync_every = int(every.value())
                try:
                    save_preferences(self.app.paths.config_file, prefs)
                except (ConfigError, OSError) as exc:
                    error.setText(safe_label("cannot save: %s" % exc))
                    continue
                logsetup.set_level(prefs.log_level)
                if chk_forget.value() == yui.YCheckBoxState.YCheckBox_on:
                    self.vm.forget_remote_senders()
                self._sync_prefs = None             # read again
                self.set_status("preferences saved")
                break
        dlg.destroy()

    def edit_outbox(self, outbox_id):
        """Outbox > Edit: the waiting message goes back to the compose
        window. Sent or saved from there, the old one leaves the outbox;
        dropped, it waits again as before. KeyError when it is gone."""
        names = {aid: name for aid, name, _k in self.vm.archive.accounts()}
        row = self.vm._outbox_item(outbox_id)
        cfg = next((a for a in self.sending_accounts()
                    if a.name == names.get(row["account_id"])), None)
        if cfg is None:
            self.set_status("the account of this message cannot send any more")
            return
        draft, account_name, restore = self.vm.outbox_take(
            outbox_id, cfg.sender_address())
        outcome = None
        try:
            outcome = self._compose_dialog(draft, account_name)
        finally:
            if outcome is None:
                self.vm.outbox_restore(outbox_id, restore)
            else:
                self.vm.outbox_cancel(outbox_id)
        if outcome is not None and outcome != SAVED_DRAFT and not outcome:
            self.request_sync(full=(self.sync_prefs()[0] == "all"))

    def outbox_dialog(self):
        """List mail not sent yet; release it at once or cancel it."""
        from manatools.aui.yui_common import YTableItem
        yui, f = self.yui, self.factory
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        header = yui.YTableHeader()
        for col in ("State", "When / problem", "To", "Subject"):
            header.addColumn(col)
        table = f.createTable(box, header, False)
        table.setStretchable(yui.YUIDimension.YD_VERT, True)
        table.setStretchable(yui.YUIDimension.YD_HORIZ, True)
        row = f.createHBox(box)
        b_now = f.createPushButton(row, "Send now / retry")
        b_edit = f.createPushButton(row, "Edit...")
        b_drop = f.createPushButton(row, "Cancel sending")
        f.createHStretch(row)
        b_close = f.createPushButton(row, "Close")

        last = []

        def fill():
            rows = self.vm.outbox_rows()
            if rows == last:            # nothing moved: no redraw, no flicker
                return
            last[:] = rows
            sel = table.selectedItem()
            keep = sel.data() if sel is not None else None
            table.deleteAllItems()
            items = []
            for r in rows:
                item = YTableItem("")
                item.addCells(r.state, r.when, r.to, r.subject)
                item.setData(r.outbox_id)
                items.append(item)
            table.addItems(items)
            for item in items:
                if item.data() == keep:
                    table.selectItem(item)

        fill()
        while True:
            ev = dlg.waitForEvent(1000)
            et = ev.eventType()
            if et == yui.YEventType.CancelEvent:
                break
            if et == yui.YEventType.TimeoutEvent:
                fill()                  # the countdowns move
                continue
            if et != yui.YEventType.WidgetEvent:
                continue
            w = ev.widget()
            if w == b_close:
                break
            sel = table.selectedItem()
            oid = sel.data() if sel is not None else None
            if w in (b_now, b_drop, b_edit) and oid is None:
                continue
            try:
                if w == b_now:
                    self.vm.outbox_send_now(oid)
                elif w == b_edit:
                    try:
                        self.edit_outbox(oid)
                    except KeyError:
                        self._popup("This message is being sent right now, or "
                                    "was sent already: it cannot be edited any "
                                    "more.", "OK", cancel=None)
                elif w == b_drop and self._popup(
                        "Discard this message? It will not be sent.", "Discard"):
                    if not self.vm.outbox_cancel(oid):
                        # said plainly: "it will not be sent" would be a lie
                        self._popup("Too late: this message is being sent "
                                    "right now, or was sent already.", "OK",
                                    cancel=None)
            except KeyError:
                pass                    # sent meanwhile by a running sync
            fill()
        dlg.destroy()
        self.schedule_send()
        self.set_status("outbox: %s" % (self.vm.outbox_summary() or "empty"))

    def schedule_send(self):
        """Remember when the next held message falls due."""
        self.next_send_at = self.vm.next_send_due(self.sync_started)

    def sync_prefs(self):
        """``(sync_after_change, sync_every)`` from the preferences, read
        once and again after File > Preferences saved them."""
        if self._sync_prefs is None:
            prefs = self.preferences()
            self._sync_prefs = (prefs.sync_after_change, prefs.sync_every)
        return self._sync_prefs

    def _has_accounts(self) -> bool:
        try:
            return bool(load_accounts(self.app.paths.config_file))
        except ConfigError:
            return False

    def request_sync(self, full=False):
        """Ask for a sync at the next tick (nothing when auto sync is off).
        A quick one covers only the queued work, see `App.sync`; a full one
        asked for meanwhile is not downgraded."""
        self.sync_requested = self.auto_sync
        self.sync_full = self.sync_full or (full and self.auto_sync)

    def start_sync(self, full=True):
        started = time.time()
        fn = self._sync_fn
        if not full:
            # a replaced sync function (tests) also serves as the quick one
            fn = self._quick_fn or (self._default_quick_sync
                                    if fn == self._default_sync else fn)
        if self.runner.start(lambda: self._reported(fn)):
            _log.info("%s sync started", "full" if full else "quick")
            self.sync_started = started
            if full:
                self.last_full_sync = time.monotonic()
            self.set_status("syncing..." if full else "syncing the changes...")

    def poll_sync(self):
        if self.runner.done.is_set():
            self.runner.done.clear()
            problems = logsetup.problems(self.sync_log)
            _log.info("sync finished%s, %d problem(s)",
                      " with an error" if self.runner.error else "", len(problems))
            note = self.runner.status
            waiting = self.vm.pending_changes()
            if self.runner.error and waiting:
                # nothing is lost when the server cannot be reached
                note += "; %d change(s) are kept and go out at the next sync" % waiting
            if problems:
                note += "; %d problem(s), see File > Sync report" % len(problems)
            outbox = self.vm.outbox_summary()
            self.schedule_send()
            self.reload_tree()
            fid = self.current_folder
            if fid is not None and fid not in self.tree_items:
                # the folder on screen is gone on the server, and so here
                fid = self.current_folder = None
                self.table.deleteAllItems()
                self.clear_reader()
            if self.search_text is not None:    # a search stays on screen
                self.show_search(self.search_text,
                                 keep_message=self.current_message)
                fid = None
            elif fid is None:                   # first sync: open the inbox
                fid = self.vm.default_folder()
            if fid in self.tree_items:
                self.tree.selectItem(self.tree_items[fid])
            if fid is not None:
                # the message being read stays selected and open: actions
                # start a sync, and its end must not blank the reader
                self.show_folder(fid, keep_message=self.current_message)
            self.set_status(note + ("; outbox: " + outbox if outbox else ""))
        elif self.runner.running:
            self.refresh_while_syncing()

    def refresh_while_syncing(self, now=None):
        """Redraw the list as mail lands, so it fills newest first during a
        sync instead of staying empty until the end. A first sync opens the
        inbox as soon as it has mail."""
        now = time.monotonic() if now is None else now
        if now - self._live_at < LIVE_REFRESH:
            return
        self._live_at = now
        if self.search_text is not None:        # a search is on screen
            return
        fid = self.current_folder
        first = fid is None
        if first:
            fid = self.vm.default_folder()
            if fid is None:
                return
        sig = self.vm.list_signature(fid)
        if (fid, sig) == self._shown or (first and not sig[0]):
            return
        if first:
            self.reload_tree()
            if fid in self.tree_items:
                self.tree.selectItem(self.tree_items[fid])
        self.show_folder(fid, keep_message=self.current_message, quiet=True)
        self.set_status("%s %d message(s) here so far" % (
            self.runner.status, sig[0]))

    # -- event loop --------------------------------------------------------

    def handle(self, ev):
        """Process one event; return False to quit."""
        yui = self.yui
        et = ev.eventType()
        if et == yui.YEventType.CancelEvent:
            return False
        if et == yui.YEventType.TimeoutEvent:
            self.poll_sync()
            if (self.auto_sync and self.next_send_at is not None
                    and time.time() >= self.next_send_at and not self.runner.running):
                self.next_send_at = None
                self.sync_requested = True      # held mail fell due: send it
            every = self.sync_prefs()[1] * 60
            if (self.auto_sync and every and not self.runner.running
                    and time.monotonic() - self.last_full_sync >= every):
                if self._has_accounts():
                    self.request_sync(full=True)    # the periodic check for new mail
                else:
                    self.last_full_sync = time.monotonic()
            if self.sync_requested and not self.runner.running:
                full, self.sync_requested, self.sync_full = self.sync_full, False, False
                self.start_sync(full=full)
        elif et == yui.YEventType.MenuEvent:
            item = ev.item()
            if self.ctx_actions and self.context_pick(item):
                return True
            if item is self.mi_quit:
                return False
            if item is self.mi_sync:
                if self.runner.running:
                    self.set_status("a sync is already running")
                else:
                    self.start_sync()
            elif item is self.mi_addacc:
                self.act_add_account()
            elif item is self.mi_accounts:
                self.accounts_dialog()
            elif item is self.mi_newlocal:
                self.act_new_local_archive()
            elif item is self.mi_newfolder:
                self.act_new_local_folder()
            elif item is self.mi_export:
                self.act_export_local_archive()
            elif item is self.mi_import:
                self.act_import_local_archive()
            elif item is self.mi_rename:
                self.act_rename_local()
            elif item is self.mi_dellocal:
                self.act_delete_local()
            elif item is self.mi_attach:
                self.act_attach_archive()
            elif item is self.mi_detach:
                self.act_detach_archive()
            elif item is self.mi_prefs:
                self.preferences_dialog()
            elif item is self.mi_outbox:
                self.outbox_dialog()
            elif item is self.mi_manual:
                self.show_manual()
            elif item is self.mi_credits:
                self.show_credits()
            elif item is self.mi_about:
                self.show_about()
            elif item is self.mi_logdir:
                self.open_log_folder()
            elif item is self.mi_report:
                self.show_sync_report()
            elif item is self.mi_window:
                self.message_dialog()
            elif item is self.mi_unread:
                self.act_on_message("unread")
            elif item is self.mi_read:
                self.act_on_message("read")
            elif item is self.mi_flag:
                self.act_on_message("flag")
            elif item is self.mi_search:
                text = self._popup("Search all mail\nWords in the subject, the "
                                   "sender, the recipients or the text.",
                                   "Search", label="Search for")
                if text and text.strip():
                    self.show_search(text.strip())
            elif item is self.mi_move:
                self.move_or_copy("move")
            elif item is self.mi_copy:
                self.move_or_copy("copy")
            elif item is self.mi_spam:
                self.act_on_message("spam")
            elif item is self.mi_delete:
                self.act_on_message("delete")
            elif item is self.mi_new:
                self.act_compose("new")
            elif item is self.mi_reply:
                self.act_compose("reply")
            elif item is self.mi_replyall:
                self.act_compose("replyall")
            elif item is self.mi_forward:
                self.act_compose("forward")
            elif item is self.mi_edit:
                self.act_compose("edit")
        elif et == yui.YEventType.WidgetEvent:
            w = ev.widget()
            if w in (self.tree, self.table) and self.has_context_menu and \
                    ev.reason() == yui.YEventReason.ContextMenuCancelled:
                self.ctx_root, self.ctx_actions, self.ctx_message = None, {}, None
            elif w == self.tree and self.has_context_menu and \
                    ev.reason() == yui.YEventReason.ContextMenuActivated:
                self.open_tree_menu()
            elif w == self.tree:
                sel = self.tree.selectedItem()
                if sel is not None and sel.data() is not None:
                    self.show_folder(sel.data())
            elif w == self.table and self.has_context_menu and \
                    ev.reason() == yui.YEventReason.ContextMenuActivated:
                self.open_message_menu()
            elif w == self.table and ev.reason() == yui.YEventReason.Activated:
                # double click, or Enter on a row
                sel = self.table.selectedItem()
                if sel is not None and sel.data() is not None:
                    self.message_dialog(sel.data())
            elif w == self.table:
                sel = self.table.selectedItem()
                if sel is not None and sel.data() is not None:
                    self.show_message(sel.data())
            elif w == self.chk_plain:
                self.vm.plain_text = (self.chk_plain.value()
                                      == yui.YCheckBoxState.YCheckBox_on)
                if self.current_rendered is not None:
                    allow = self.view.allowRemote()
                    self.view.setHtml(self.vm.body_for_view(self.current_rendered))
                    self.view.setAllowRemote(allow)
            elif w in self.quick:
                self.quick_action(self.quick[w])
            elif w == self.btn_older:
                self.load_older()
            elif w == self.btn_att_save:
                self.save_attachment()
            elif w == self.btn_att_open:
                self.open_attachment()
            elif w == self.btn_remote:
                self.view.setAllowRemote(True)
                self._remote_state(False)
            elif w == self.btn_remote_sender and self.current_rendered is not None:
                addr = self.vm.allow_remote_sender(self.current_rendered)
                if addr:
                    self.view.setAllowRemote(True)
                    self._remote_state(False)
                    self.set_status("remote content is now always loaded for %s "
                                    "(File > Preferences can forget it)" % addr)
            elif w == self.view:
                self.open_link(self.view.lastActivatedUrl())
        return True

    def quick_action(self, action):
        """A quick bar button was pressed."""
        if action == "new":
            self.act_compose("new")
        elif action == "reply":
            self.act_compose("reply")
        elif action == "sync":
            if self.runner.running:
                self.set_status("a sync is already running")
            else:
                self.start_sync()
        elif action == "newlocal":
            self.act_new_local_archive()
        else:                       # spam, delete
            self.act_on_message(action)

    def _big_icons(self):
        """Give the quick bar buttons icons of QUICK_ICON pixels.

        manatools has no call for the icon size, so this reaches the toolkit
        widget, and only once the window is open (it does not exist before).
        Where that fails (web, ncurses) the buttons keep the default size."""
        for btn in self.quick:
            try:
                w = getattr(btn, "_backend_widget", None)
                if hasattr(w, "setIconSize"):               # Qt
                    w.setIconSize(type(w.iconSize())(QUICK_ICON, QUICK_ICON))
                elif hasattr(w, "get_child"):               # GTK: box of image, label
                    img = w.get_child().get_first_child()
                    if hasattr(img, "set_pixel_size"):
                        # asked from the theme again: the first one was
                        # loaded small and would only be stretched
                        img.set_from_icon_name(btn._icon_name)
                        img.set_pixel_size(QUICK_ICON)
            except Exception:
                _log.debug("quick bar: icon size not set", exc_info=True)
                return

    def run(self):
        self.dlg.open()
        self._big_icons()
        _log.info("main window opened")
        if wire_trace() and not self._popup(TRACE_WARNING, "Continue", "Quit"):
            self.dlg.destroy()
            self.temp.cleanup()
            return
        if not load_accounts(self.app.paths.config_file):
            self.act_add_account()
        else:
            # the first periodic check is due at once: new mail at start
            self.last_full_sync = float("-inf")
        guard = EventGuard(lambda: self.set_status("internal error, see the log"))
        while True:
            if not guard(self.handle, self.dlg.waitForEvent(500)):
                break
        _log.info("main window closed")
        self.drop_connections(close=True)
        self.vm.close_attached()
        self.dlg.destroy()
        self.temp.cleanup()


def run_gui(app: App):
    """Entry point for ``cyletter gui``."""
    from cyletter.core.store import Archive, WrongPassphrase
    _, YUI_ui, yui = _import_aui()
    _log_startup()
    passphrase = os.environ.get("CYLETTER_PASSPHRASE") or app.secrets.get("archive")
    if not app.paths.archive.exists():
        # First run: started from a launcher there is no terminal to read
        # "run cyletter init first" on, so the window asks and creates it.
        passphrase = passphrase or MainWindowPrompt().create()
        if passphrase is None:
            return
        app.create_archive(passphrase)
    asked, error = passphrase is None, None
    while True:
        if asked:
            # On the web backend this is a modal in the page, which needs the
            # process-wide server of the htmlview manatools: an older one shuts
            # the page down when the popup closes.
            passphrase = MainWindowPrompt().ask(error)
            if passphrase is None:
                return
        register_secret(passphrase)
        try:
            archive = Archive.open(app.paths.archive, passphrase)
            break
        except WrongPassphrase:
            if not asked:
                raise CliError("wrong passphrase") from None
            error = "Wrong passphrase, try again."
    try:
        MainWindow(app, passphrase, archive).run()
    finally:
        archive.close()


def _log_startup():
    import manatools
    try:
        import manatools.aui.yui_html  # noqa: F401
        html = "yes"
    except ImportError:
        html = "no"
    _log.info("GUI: MUI_BACKEND=%s, manatools %s, YHtmlView %s",
              os.environ.get("MUI_BACKEND") or "(auto)",
              os.path.dirname(manatools.__file__), html)


class MainWindowPrompt:
    """Passphrase prompt shown before the main window exists."""

    def create(self):
        """First run: ask twice for the passphrase of the archive to make.
        Returns it, or None when the user gave up."""
        from .viewmodel import new_passphrase_problem
        YUI, YUI_ui, yui = _import_aui()
        f = YUI_ui().widgetFactory()
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        f.createLabel(box, "Create your mail archive")
        f.createLabel(box, "cyletter keeps your mail in one encrypted file. "
                           "Choose its passphrase.")
        f.createLabel(box, "There is no way to recover a forgotten passphrase.")
        first = f.createInputField(box, "Passphrase", password_mode=True)
        second = f.createInputField(box, "Repeat it", password_mode=True)
        hint = f.createLabel(box, "")
        row = f.createHBox(box)
        ok = f.createPushButton(row, "Create")
        cancel = f.createPushButton(row, "Quit")
        ok.setDefault(True)
        value = None
        while True:
            ev = dlg.waitForEvent()
            if ev.eventType() == yui.YEventType.CancelEvent:
                break
            if ev.eventType() == yui.YEventType.WidgetEvent:
                if ev.widget() == cancel:
                    break
                if ev.widget() == ok:
                    problem = new_passphrase_problem(first.value(), second.value())
                    if problem is None:
                        value = first.value()
                        break
                    hint.setText(problem)
        dlg.destroy()
        return value

    def ask(self, error=None):
        YUI, YUI_ui, yui = _import_aui()
        f = YUI_ui().widgetFactory()
        dlg = f.createPopupDialog()
        box = f.createVBox(dlg)
        f.createLabel(box, "Archive passphrase")
        hint = f.createLabel(box, error or "")
        field = f.createInputField(box, "Passphrase", password_mode=True)
        row = f.createHBox(box)
        ok = f.createPushButton(row, "OK")
        cancel = f.createPushButton(row, "Cancel")
        # Enter unlocks: the first window must not need the mouse. Through the
        # button, not dlg.setDefaultButton(): the web backend only marks the
        # button (and so binds Enter) from setDefault().
        ok.setDefault(True)
        value = None
        while True:
            ev = dlg.waitForEvent()
            if ev.eventType() == yui.YEventType.CancelEvent:
                break
            if ev.eventType() == yui.YEventType.WidgetEvent:
                if ev.widget() == ok:
                    value = field.value() or None
                    if value is None:       # OK on nothing is not "quit"
                        hint.setText("Enter the passphrase.")
                        continue
                    break
                if ev.widget() == cancel:
                    break
        dlg.destroy()
        return value
