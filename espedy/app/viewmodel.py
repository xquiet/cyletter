# SPDX-License-Identifier: GPL-3.0-or-later
"""Toolkit-free state behind the main window: tree, list and reading pane."""

import html as _html
import threading
from email.utils import parseaddr
from dataclasses import dataclass
from datetime import datetime, timezone

from espedy.core.mime import (Draft, RenderedMessage, build_message, make_forward,
                              make_reply, render_message)
from espedy.core.sync import actions
from espedy.core.textsafe import safe_label, strip_controls

LIST_LIMIT = 2000


@dataclass
class FolderNode:
    label: str
    folder_id: int | None            # None for account nodes
    children: list


@dataclass
class MessageRow:
    message_id: int
    unread: bool
    attachment: bool
    date: str
    sender: str
    subject: str
    flagged: bool = False


def _fmt_date(ts):
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M")


class MailViewModel:
    def __init__(self, archive):
        self.archive = archive
        self.plain_text = False       # HTML is the default view

    def folder_tree(self) -> list[FolderNode]:
        roots = []
        for aid, name, _kind in self.archive.accounts():
            nodes = {}
            root = FolderNode(name, None, [])
            for fid, path, _su, count in self.archive.folder_paths(aid):
                parts = path.split("/")
                parent = root
                for i, part in enumerate(parts):
                    key = "/".join(parts[:i + 1])
                    if key not in nodes:
                        node = FolderNode(part, None, [])
                        nodes[key] = node
                        parent.children.append(node)
                    parent = nodes[key]
                parent.folder_id = fid
                if count:
                    parent.label = "%s (%d)" % (parts[-1], count)
            roots.append(root)
        return roots

    def messages(self, folder_id) -> tuple[list[MessageRow], bool]:
        """Newest first; second value tells whether the list was truncated."""
        rows = self.archive.list_messages(folder_id)
        truncated = len(rows) > LIST_LIMIT
        rows = rows[-LIST_LIMIT:][::-1]
        return [MessageRow(mid, "\\Seen" not in (flags or "").split(),
                           bool(att), _fmt_date(date),
                           parseaddr(sender)[0] or parseaddr(sender)[1] or sender,
                           subject,
                           "\\Flagged" in (flags or "").split())
                for mid, _uid, date, subject, sender, flags, att in rows], truncated

    def open_message(self, message_id, mark_read=False) -> RenderedMessage:
        rendered = render_message(self.archive.raw_message(message_id))
        if mark_read:
            actions.mark_read(self.archive, message_id)
        return rendered

    def set_read(self, message_id, read):
        actions.mark_read(self.archive, message_id, read)

    def toggle_flagged(self, message_id):
        loc = self.archive.message_location(message_id)
        flagged = "\\Flagged" in (loc[2] or "").split()
        actions.mark_flagged(self.archive, message_id, not flagged)

    def delete(self, message_id) -> str:
        return actions.delete_message(self.archive, message_id)

    # -- attachments ---------------------------------------------------------

    @staticmethod
    def attachment_labels(rendered) -> list[str]:
        return [safe_label("%s (%s, %s)" % (a.name, a.mime, _human(a.size)), 120)
                for a in rendered.attachments]

    # -- composing -----------------------------------------------------------

    def prepare_draft(self, kind, account_cfg, message_id=None) -> Draft:
        """*kind*: new, reply, replyall or forward. Needs a sending account."""
        sender = account_cfg.sender_address()
        if kind == "new" or message_id is None:
            return Draft(from_addr=sender)
        original = render_message(self.archive.raw_message(message_id))
        if kind == "forward":
            return make_forward(original, sender)
        return make_reply(original, sender, reply_all=(kind == "replyall"),
                          my_addresses=[account_cfg.email])

    def queue_draft(self, draft, account_name) -> int:
        """Validate and put *draft* in the outbox; raises ComposeError."""
        raw, env_from, rcpts = build_message(draft)
        account_id = self.archive.find_account(account_name)
        if account_id is None:
            account_id = self.archive.add_account(account_name, "imap")
        return self.archive.queue_outgoing(account_id, env_from, rcpts, raw,
                                           draft.subject)

    def outbox_summary(self) -> str:
        items = self.archive.outbox_items()
        failed = sum(1 for i in items if i["state"] == "failed")
        queued = sum(1 for i in items if i["state"] == "queued")
        parts = []
        if queued:
            parts.append("%d to send" % queued)
        if failed:
            parts.append("%d FAILED (espedy outbox)" % failed)
        return ", ".join(parts)

    def pending_changes(self) -> int:
        return len(self.archive.pending_ops())

    def body_for_view(self, rendered: RenderedMessage) -> str:
        """Header block plus body, as one document for the sanitising view.

        Headers are escaped HTML inside the view, not a toolkit label: labels
        may guess rich text from '<' and a hostile sender could restyle them.
        """
        from espedy.core.mime.render import text_to_html
        body = text_to_html(rendered.text) if self.plain_text else rendered.html
        return self.headers_html(rendered) + body

    @staticmethod
    def headers_html(rendered: RenderedMessage) -> str:
        rows = [("From", rendered.sender), ("To", rendered.to)]
        if rendered.cc:
            rows.append(("Cc", rendered.cc))
        rows += [("Date", rendered.date), ("Subject", rendered.subject)]
        if rendered.attachments:
            rows.append(("Attachments", ", ".join(
                "%s (%s)" % (a.name, _human(a.size)) for a in rendered.attachments)))
        cells = "".join(
            '<tr><td style="color:#555;padding-right:10px;vertical-align:top;'
            'width:1%%;white-space:nowrap">%s</td>'
            '<td>%s</td></tr>' % (_html.escape(k), _html.escape(strip_controls(v)))
            for k, v in rows)
        return ('<table style="font-family:sans-serif;font-size:90%%;'
                'border-bottom:1px solid #ccc;width:100%%;margin-bottom:8px">%s</table>'
                % cells)

    @staticmethod
    def headers_text(rendered: RenderedMessage) -> str:
        lines = ["From: %s" % rendered.sender, "To: %s" % rendered.to]
        if rendered.cc:
            lines.append("Cc: %s" % rendered.cc)
        lines += ["Date: %s" % rendered.date, "Subject: %s" % rendered.subject]
        if rendered.attachments:
            lines.append("Attachments: " + ", ".join(
                "%s (%d KB)" % (a.name, max(1, a.size // 1024))
                for a in rendered.attachments))
        return "\n".join(lines)


def _human(n):
    for unit in ("B", "KB", "MB"):
        if n < 1024 or unit == "MB":
            return "%d %s" % (n, unit) if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1024


class SyncRunner:
    """Run an arbitrary sync callable on a worker thread; poll from the UI."""

    def __init__(self):
        self._thread = None
        self.status = ""
        self.error = None
        self.done = threading.Event()

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def start(self, fn):
        if self.running:
            return False
        self.done.clear()
        self.error = None
        self.status = "syncing..."

        def work():
            try:
                fn()
                self.status = "sync finished"
            except Exception as exc:    # shown in the status line
                self.error = exc
                self.status = "sync failed: %s" % exc
            finally:
                self.done.set()

        self._thread = threading.Thread(target=work, daemon=True)
        self._thread.start()
        return True
