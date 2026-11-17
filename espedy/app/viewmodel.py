# SPDX-License-Identifier: GPL-3.0-or-later
"""Toolkit-free state behind the main window: tree, list and reading pane."""

import html as _html
import logging
import threading
import time
from email.utils import parseaddr
from dataclasses import dataclass
from datetime import datetime, timezone

from espedy.core.mime import (Draft, RenderedMessage, build_message, make_forward,
                              make_reply, render_message)
from espedy.core.smtp import describe_wait
from espedy.core.sync import actions
from espedy.core.textsafe import menu_label, safe_label, strip_controls

LIST_LIMIT = 2000

log = logging.getLogger(__name__)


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


@dataclass
class OutboxRow:
    outbox_id: int
    state: str                       # held, queued (due) or failed
    when: str                        # "in 45 s", "next sync", or the error
    to: str
    subject: str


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

    def default_folder(self):
        """The first account's inbox, opened when nothing is shown yet."""
        for aid, _name, _kind in self.archive.accounts():
            fid = self.archive.special_folder(aid, "inbox")
            if fid is not None:
                return fid
        return None

    def list_signature(self, folder_id):
        """Compare two of these to tell whether the list needs redrawing."""
        return self.archive.folder_signature(folder_id)

    def has_older(self, folder_id) -> bool:
        """Older mail of this folder is still only on the server."""
        return folder_id is not None and \
            self.archive.folder_floor(folder_id) is not None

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

    def move(self, message_id, folder_id):
        actions.move_message(self.archive, message_id, folder_id)

    def copy(self, message_id, folder_id) -> str:
        return actions.copy_message(self.archive, message_id, folder_id)

    def folder_targets(self, message_id) -> list[tuple[int, str]]:
        """Folders a message can be moved or copied to: ``[(folder_id, label)]``.

        Only the message's own account (moving across accounts is not
        supported), without its current folder, in tree order. Labels are the
        full folder path, made safe for a label and with '&' doubled so menus
        do not take it for a mnemonic.
        """
        loc = self.archive.message_location(message_id)
        if loc is None:
            return []
        info = self.archive.folder_info(loc[0])
        out = []
        for fid, path, _su, _count in self.archive.folder_paths(info["account_id"]):
            if fid == loc[0]:
                continue
            if info["kind"] == "imap" and \
                    self.archive.folder_info(fid)["remote_name"] is None:
                continue
            out.append((fid, menu_label(path)))
        return out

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

    def queue_draft(self, draft, account_name, delay=0) -> int:
        """Validate and put *draft* in the outbox, held *delay* seconds;
        raises ComposeError."""
        raw, env_from, rcpts = build_message(draft)
        account_id = self.archive.find_account(account_name)
        if account_id is None:
            account_id = self.archive.add_account(account_name, "imap")
        return self.archive.queue_outgoing(account_id, env_from, rcpts, raw,
                                           draft.subject,
                                           send_after=time.time() + delay)

    def outbox_summary(self, now=None) -> str:
        now = time.time() if now is None else now
        items = self.archive.outbox_items()
        failed = sum(1 for i in items if i["state"] == "failed")
        queued = [i for i in items if i["state"] == "queued"]
        held = [i for i in queued if i["send_after"] > now]
        parts = []
        if len(queued) > len(held):
            parts.append("%d to send" % (len(queued) - len(held)))
        if held:
            parts.append("%d held, next in %s" % (len(held), describe_wait(
                min(i["send_after"] for i in held) - now)))
        if failed:
            parts.append("%d FAILED (Compose > Outbox)" % failed)
        return ", ".join(parts)

    def outbox_rows(self, now=None) -> list[OutboxRow]:
        now = time.time() if now is None else now
        rows = []
        for i in self.archive.outbox_items():
            if i["state"] == "sent":
                continue                # out already; only the Sent copy is pending
            if i["state"] == "failed":
                state, when = "failed", i["last_error"]
            elif i["send_after"] > now:
                state, when = "held", "in " + describe_wait(i["send_after"] - now)
            else:
                state, when = "queued", "next sync"
            rows.append(OutboxRow(i["id"], state, safe_label(when, 200),
                                  safe_label(", ".join(i["rcpts"]), 200),
                                  safe_label(i["subject"] or "(no subject)", 200)))
        return rows

    def outbox_send_now(self, outbox_id):
        """Release a held message (or retry a failed one) at the next sync."""
        item = self._outbox_item(outbox_id)
        if item["state"] == "failed":
            self.archive.outbox_update(outbox_id, state="queued", error="",
                                       send_after=time.time())
        elif item["state"] == "queued":
            self.archive.outbox_update(outbox_id, send_after=time.time())

    def outbox_cancel(self, outbox_id):
        """Drop a message that has not gone out yet."""
        if self._outbox_item(outbox_id)["state"] != "sent":
            self.archive.outbox_delete(outbox_id)

    def _outbox_item(self, outbox_id):
        for item in self.archive.outbox_items():
            if item["id"] == outbox_id:
                return item
        raise KeyError(outbox_id)

    def next_send_due(self, after=0):
        """Time the next held message falls due after *after*, or None."""
        return self.archive.outbox_next_due(after)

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
    """Run an arbitrary sync callable on a worker thread; poll from the UI.

    A callable that returns a string sets the final status line with it."""

    def __init__(self):
        self._thread = None
        self.status = ""
        self.error = None
        self.done = threading.Event()

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def start(self, fn, status="syncing..."):
        if self.running:
            return False
        self.done.clear()
        self.error = None
        self.status = status

        def work():
            try:
                note = fn()
                self.status = note if isinstance(note, str) else "sync finished"
            except Exception as exc:    # shown in the status line
                log.exception("%s failed", status.rstrip("."))
                self.error = exc
                self.status = "sync failed: %s" % exc
            finally:
                self.done.set()

        self._thread = threading.Thread(target=work, daemon=True)
        self._thread.start()
        return True


class EventGuard:
    """Keep the event loop alive when handling one event raises: log it, tell
    the user, carry on. Gives up (returns False, so the window quits) after
    *limit* failures in a row."""

    def __init__(self, on_error, limit=5):
        self.on_error = on_error
        self.limit = limit
        self.failures = 0

    def __call__(self, handle, ev):
        try:
            result = handle(ev)
        except Exception:
            self.failures += 1
            log.exception("error while handling an event")
            try:
                self.on_error()
            except Exception:
                log.exception("error while reporting an error")
            if self.failures >= self.limit:
                log.critical("%d failures in a row; closing the window", self.failures)
                return False
            return True
        self.failures = 0
        return result
