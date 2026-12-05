# SPDX-License-Identifier: GPL-3.0-or-later
"""Toolkit-free state behind the main window: tree, list and reading pane."""

import asyncio
import html as _html
import json
import logging
import threading
import time
from email.utils import getaddresses, parseaddr
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime, timezone

from cyletter.core.mime import (Draft, RenderedMessage, build_draft, build_message, is_risky,
                              list_address, make_edit,
                              make_forward, make_reply, render_message)
from cyletter.core.smtp import describe_wait
from cyletter.core.store import local
from cyletter.core.sync import actions
from cyletter.core.textsafe import menu_label, safe_label, strip_controls

from .logsetup import _loop_exception as logsetup_loop_exception

LIST_LIMIT = 2000
SLOT = 1 << 40          # ids of the n-th attached archive file start at n * SLOT
READ_ONLY = "this archive file is open read-only"

log = logging.getLogger(__name__)


@dataclass
class FolderNode:
    label: str
    folder_id: int | None            # None for account nodes
    children: list
    account_id: int | None = None
    kind: str = ""                   # imap or local; attached: from a file
    slot: int = 0                    # which attached archive file, 0 = profile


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


def new_passphrase_problem(first, second):
    """Why these two entries cannot be the passphrase of a new archive, in
    words for the user, or None when they can."""
    if not first:
        return "Enter a passphrase."
    if first != second:
        return "The two passphrases differ."
    return None


def _sender_shown(sender) -> str:
    """The From column: the display name, or the address without one. A name
    that itself looks like an address ("security@bank.example" <x@evil.example>)
    is shown with the real address beside it."""
    name, addr = parseaddr(sender or "")
    if name and "@" in name and addr:
        return "%s <%s>" % (name, addr)
    return name or addr or (sender or "")


def _fmt_date(ts):
    if not ts:
        return "-"
    # local time, like every clock the user sees; the reader shows the
    # Date header as the sender wrote it
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


class MailViewModel:
    def __init__(self, archive):
        self.archive = archive
        self.attached = {}            # slot -> Archive opened read-only
        self._next_slot = 1
        self.plain_text = False       # HTML is the default view

    # -- attached archive files ----------------------------------------------
    #
    # An attached file is a second Archive, opened read-only for this session.
    # Its folder and message ids are shifted by slot * SLOT, so every id the
    # window holds tells which archive it belongs to (`_at`).

    def _at(self, ident):
        """``(archive, id inside it, slot)`` for a folder or message id."""
        slot, inner = divmod(ident, SLOT)
        if slot == 0:
            return self.archive, inner, 0
        arch = self.attached.get(slot)
        if arch is None:
            raise actions.ActionError("that archive file is closed")
        return arch, inner, slot

    def is_read_only(self, ident) -> bool:
        return ident is not None and ident >= SLOT

    def attach(self, path, passphrase) -> int:
        """Open an archive file read-only beside the profile; returns its slot."""
        path = Path(path).resolve()
        if path == Path(self.archive.path).resolve():
            raise local.LocalArchiveError("that is the open profile archive")
        if any(Path(a.path).resolve() == path for a in self.attached.values()):
            raise local.LocalArchiveError("that file is already open")
        arch = local.open_readonly(path, passphrase)
        slot, self._next_slot = self._next_slot, self._next_slot + 1
        self.attached[slot] = arch
        log.info("archive file %s attached read-only (slot %d)", path, slot)
        return slot

    def detach(self, slot):
        arch = self.attached.pop(slot, None)
        if arch is not None:
            arch.close()
            log.info("archive file in slot %d closed", slot)

    def close_attached(self):
        for slot in list(self.attached):
            self.detach(slot)

    # -- tree and list ---------------------------------------------------------

    @staticmethod
    def _account_nodes(arch, slot):
        roots = []
        for aid, name, kind in arch.accounts():
            if slot:                    # a file from anywhere: nothing as-is
                kind, clean = "attached", lambda t: safe_label(t, 100)
                name = "%s [read-only]" % clean(name)
            else:
                clean = str
            nodes = {}
            root = FolderNode(name, None, [], aid, kind, slot)
            unread = arch.folder_unread()
            for fid, path, _su, count in arch.folder_paths(aid):
                parts = path.split("/")
                parent = root
                for i, part in enumerate(parts):
                    key = "/".join(parts[:i + 1])
                    if key not in nodes:
                        node = FolderNode(clean(part), None, [], aid, kind, slot)
                        nodes[key] = node
                        parent.children.append(node)
                    parent = nodes[key]
                parent.folder_id = slot * SLOT + fid
                # "INBOX (2/120)": two unread of 120; "Sent (40)": all read
                if unread.get(fid):
                    parent.label = "%s (%d/%d)" % (clean(parts[-1]), unread[fid], count)
                elif count:
                    parent.label = "%s (%d)" % (clean(parts[-1]), count)
            roots.append(root)
        return roots

    def folder_tree(self) -> list[FolderNode]:
        """The profile's accounts and local archives, then the attached files."""
        roots = self._account_nodes(self.archive, 0)
        for slot, arch in self.attached.items():
            roots += self._account_nodes(arch, slot)
        return roots

    def messages(self, folder_id) -> tuple[list[MessageRow], bool]:
        """Newest first; second value tells whether the list was truncated."""
        arch, inner, slot = self._at(folder_id)
        rows = arch.newest_messages(inner, LIST_LIMIT + 1)
        truncated = len(rows) > LIST_LIMIT
        rows = rows[:LIST_LIMIT]
        base = slot * SLOT
        return [MessageRow(base + mid, "\\Seen" not in (flags or "").split(),
                           bool(att), _fmt_date(date),
                           _sender_shown(sender),
                           subject,
                           "\\Flagged" in (flags or "").split())
                for mid, _uid, date, subject, sender, flags, att in rows], truncated

    SEARCH_LIMIT = 200

    def search(self, text) -> tuple[list[MessageRow], bool]:
        """Mail of the profile matching *text*, newest first, as list rows;
        the second value tells that more matched than are shown."""
        ids = self.archive.search(text, self.SEARCH_LIMIT + 1)
        truncated = len(ids) > self.SEARCH_LIMIT
        found = []
        for mid in ids[:self.SEARCH_LIMIT]:
            row = self.archive.message_row(mid)
            if row is not None:
                found.append(row)
        found.sort(key=lambda r: (r[3] or 0, r[0]), reverse=True)
        return [MessageRow(mid, "\\Seen" not in (flags or "").split(), bool(att),
                           _fmt_date(date), _sender_shown(sender), subject,
                           "\\Flagged" in (flags or "").split())
                for mid, _fid, _uid, date, subject, sender, _rcpts, flags, att
                in found], truncated

    def default_folder(self):
        """The first account's inbox, opened when nothing is shown yet."""
        for aid, _name, _kind in self.archive.accounts():
            fid = self.archive.special_folder(aid, "inbox")
            if fid is not None:
                return fid
        return None

    def list_signature(self, folder_id):
        """Compare two of these to tell whether the list needs redrawing."""
        arch, inner, _slot = self._at(folder_id)
        return arch.folder_signature(inner)

    def has_older(self, folder_id) -> bool:
        """Older mail of this folder is still only on the server."""
        return folder_id is not None and not self.is_read_only(folder_id) and \
            self.archive.folder_floor(folder_id) is not None

    LARGE_MESSAGE = 2 * 1024 * 1024     # parsing this much is worth a thread

    def message_size(self, message_id) -> int:
        arch, inner, _slot = self._at(message_id)
        return arch.message_size(inner)

    def open_message(self, message_id, mark_read=False,
                     render=render_message) -> RenderedMessage:
        """*render*: what turns the raw bytes into a RenderedMessage. The
        window passes one that parses a large message on another thread, so
        the bytes are read here (the archive belongs to this thread) and
        only the parsing leaves it."""
        arch, inner, slot = self._at(message_id)
        rendered = render(arch.raw_message(inner))
        if mark_read and not slot:
            actions.mark_read(self.archive, message_id)
        # reply, forward and edit start from the message on screen: keep
        # its parsed form instead of parsing the same bytes again
        self._opened = (message_id, rendered)
        return rendered

    def _writable(self, *idents):
        if any(self.is_read_only(i) for i in idents):
            raise actions.ActionError(READ_ONLY)

    def set_read(self, message_id, read):
        self._writable(message_id)
        actions.mark_read(self.archive, message_id, read)

    def toggle_flagged(self, message_id):
        self._writable(message_id)
        loc = self.archive.message_location(message_id)
        flagged = "\\Flagged" in (loc[2] or "").split()
        actions.mark_flagged(self.archive, message_id, not flagged)

    def delete(self, message_id) -> str:
        self._writable(message_id)
        return actions.delete_message(self.archive, message_id)

    def mark_spam(self, message_id):
        """Move the message to the Junk folder of its account."""
        self._writable(message_id)
        actions.mark_junk(self.archive, message_id)

    def delete_is_final(self, message_id) -> bool:
        """Deleting this message cannot be undone: it is not moved to a
        Trash folder (it is in the Trash already, the account has none, or
        the message is a local one)."""
        self._writable(message_id)
        return actions.delete_outcome(self.archive, message_id) != "trashed"

    def move_removes_from_server(self, message_id, folder_id) -> bool:
        """This move takes the message off its server: ask before doing it."""
        if self.is_read_only(message_id) or self.is_read_only(folder_id):
            return False
        return actions.removes_from_server(self.archive, message_id, folder_id)

    def move(self, message_id, folder_id, remove_from_server=False):
        """Returns what happened to the server copy when server mail went
        into a local archive ("trashed", "deleted"), else None."""
        self._writable(message_id, folder_id)
        return actions.move_message(self.archive, message_id, folder_id,
                                    remove_from_server)

    def copy(self, message_id, folder_id) -> str:
        self._writable(folder_id)
        arch, inner, slot = self._at(message_id)
        if not slot:
            return actions.copy_message(self.archive, message_id, folder_id)
        # out of an attached file: only into a local archive of the profile
        dest = self.archive.folder_info(folder_id)
        if dest is None or dest["kind"] != "local":
            raise actions.ActionError(
                "mail from an archive file can only be copied to a local archive")
        loc = arch.message_location(inner)
        if loc is None:
            raise actions.ActionError("no such message: %s" % message_id)
        self.archive.add_message(folder_id, arch.raw_message(inner),
                                 flags=local.clean_flags(loc[2]))
        return "copied"

    def folder_targets(self, message_id, verb="move") -> list[tuple[int, str]]:
        """Folders a message can be moved or copied to: ``[(folder_id, label)]``.

        The message's own account without its current folder, in tree order,
        then the folders of the (other) local archives, labelled
        ``archive/path``. A message of an attached, read-only file can only be
        copied, and only to local archives. Labels are made safe for a label
        and have '&' doubled so menus do not take it for a mnemonic.
        """
        if self.is_read_only(message_id):
            if verb != "copy":
                return []
            return [(fid, menu_label("%s/%s" % (name, path)))
                    for aid, name in local.local_archives(self.archive)
                    for fid, path, _su, _count in self.archive.folder_paths(aid)]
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
        for aid, name in local.local_archives(self.archive):
            if aid == info["account_id"]:
                continue
            for fid, path, _su, _count in self.archive.folder_paths(aid):
                out.append((fid, menu_label("%s/%s" % (name, path))))
        return out

    # -- local archives ------------------------------------------------------

    def create_local_archive(self, name) -> int:
        return local.create(self.archive, name)

    def add_local_folder(self, node: FolderNode, name) -> int:
        """Add a folder below *node*, a local archive or one of its folders."""
        if node is None or node.kind != "local":
            raise local.LocalArchiveError(
                "select a local archive or one of its folders first")
        return local.add_folder(self.archive, node.account_id, name,
                                parent_id=node.folder_id)

    def local_archive_name(self, node: FolderNode):
        """Name of the local archive *node* belongs to, else None."""
        if node is None or node.kind != "local":
            return None
        return dict(local.local_archives(self.archive)).get(node.account_id)

    def _local_node(self, node):
        if self.local_archive_name(node) is None:
            raise local.LocalArchiveError(
                "select a local archive or one of its folders first")
        return node

    def node_contents(self, node: FolderNode):
        """``(folders, messages)`` that deleting *node* would remove."""
        node = self._local_node(node)
        if node.folder_id is None:
            return local.contents(self.archive, account_id=node.account_id)
        return local.contents(self.archive, folder_id=node.folder_id)

    def node_folder_ids(self, node: FolderNode) -> set:
        """Ids of the folders deleting *node* would remove."""
        node = self._local_node(node)
        if node.folder_id is None:
            return {f[0] for f in self.archive.folders(node.account_id)}
        return set(self.archive.folder_subtree(node.folder_id))

    def rename_node(self, node: FolderNode, name) -> str:
        """Rename a local archive (its root node) or one of its folders."""
        node = self._local_node(node)
        if node.folder_id is None:
            return local.rename(self.archive, node.account_id, name)
        return local.rename_folder(self.archive, node.folder_id, name)

    def delete_node(self, node: FolderNode):
        """Delete a local archive or folder for good; ``(folders, messages)``."""
        node = self._local_node(node)
        if node.folder_id is None:
            return local.delete(self.archive, node.account_id)
        return local.delete_folder(self.archive, node.folder_id)

    def node_name(self, node: FolderNode) -> str:
        """Current name of a local archive or folder node (no message count)."""
        node = self._local_node(node)
        if node.folder_id is None:
            return self.local_archive_name(node)
        return self.archive.folder_info(node.folder_id)["name"]

    # -- attachments ---------------------------------------------------------

    @staticmethod
    def attachment_labels(rendered) -> list[str]:
        # the warning comes first: a long name must not push it out of sight
        return [safe_label("%s%s (%s, %s)" % (
                    "[can run code] " if is_risky(a.name) else "",
                    a.name, a.mime, _human(a.size)), 120)
                for a in rendered.attachments]

    # -- composing -----------------------------------------------------------

    def prepare_draft(self, kind, account_cfg, message_id=None) -> Draft:
        """*kind*: new, reply, replyall, replylist (to the mailing list only),
        forward or edit (the message itself again: a saved draft, or a
        template). Needs a sending account."""
        sender = account_cfg.sender_address()
        if kind == "new" or message_id is None:
            return Draft(from_addr=sender)
        opened_id, opened = getattr(self, "_opened", (None, None))
        if opened_id == message_id:
            original = opened
        else:
            arch, inner, _slot = self._at(message_id)
            original = render_message(arch.raw_message(inner))
        if kind == "forward":
            return make_forward(original, sender)
        if kind == "edit":
            return make_edit(original, sender)
        return make_reply(original, sender, reply_all=(kind == "replyall"),
                          to_list=(kind == "replylist"),
                          my_addresses=[account_cfg.email])

    def list_address(self, message_id) -> str:
        """Posting address of the mailing list the message came through, ""
        when it is not list mail. Reads the headers only."""
        if message_id is None:
            return ""
        opened_id, opened = getattr(self, "_opened", (None, None))
        if opened_id == message_id:
            return list_address(opened)
        try:
            arch, inner, _slot = self._at(message_id)
            raw = arch.raw_message(inner)
        except (actions.ActionError, KeyError):
            return ""
        if not raw:
            return ""
        head = raw.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
        return list_address(render_message(head))

    def is_draft(self, message_id) -> bool:
        """The message sits in the Drafts folder of its account."""
        if message_id is None:
            return False
        try:
            arch, inner, _slot = self._at(message_id)
        except actions.ActionError:
            return False
        loc = arch.message_location(inner)
        info = arch.folder_info(loc[0]) if loc else None
        return bool(info and info["special_use"] == "drafts")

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

    def save_draft(self, draft, account_name) -> int:
        """Keep *draft* in the account's Drafts folder, uploaded at the next
        sync; raises ComposeError or ActionError."""
        raw = build_draft(draft)
        account_id = self.archive.find_account(account_name)
        if account_id is None:
            raise actions.ActionError(
                "this account has no Drafts folder yet (sync first)")
        return actions.save_draft(self.archive, account_id, raw)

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
            if i["state"] == "sending":
                state, when = "sending", "now"
            elif i["state"] == "failed":
                state, when = "failed", i["last_error"]
            elif i["send_after"] > now:
                state, when = "held", "in " + describe_wait(i["send_after"] - now)
            else:
                state, when = "queued", "next sync"
            rows.append(OutboxRow(i["id"], state, safe_label(when, 200),
                                  safe_label(", ".join(i["rcpts"]), 200),
                                  safe_label(i["subject"] or "(no subject)", 200)))
        return rows

    EDIT_HOLD = 10 * 365 * 24 * 3600    # "not before the editing is over"

    def outbox_take(self, outbox_id, from_addr):
        """Start editing a message that waits in the outbox.

        Returns ``(draft, account name, restore)``. The message is put on
        hold meanwhile, so a sync cannot send the old text while the new one
        is being written; `outbox_restore(outbox_id, restore)` gives it its
        time back when the edit is dropped, `outbox_cancel` removes it when
        the new text was sent or saved. KeyError when it is gone or already
        sent. Bcc recipients are not in the stored headers: they are the
        envelope recipients no header names.
        """
        item = self._outbox_item(outbox_id)
        # held first, and only if it still waits: from here on no sync can
        # take it (one being sent or sent already cannot be edited)
        if not self.archive.outbox_hold(outbox_id, time.time() + self.EDIT_HOLD):
            raise KeyError(outbox_id)
        rendered = render_message(self.archive.outbox_raw(outbox_id))
        draft = make_edit(rendered, from_addr)
        named = {a.lower() for _n, a in getaddresses(draft.to + draft.cc)}
        draft.bcc = [r for r in item["rcpts"] if r.lower() not in named]
        names = {aid: name for aid, name, _k in self.archive.accounts()}
        return draft, names.get(item["account_id"]), (item["state"], item["send_after"])

    def outbox_restore(self, outbox_id, restore):
        """The edit was dropped: the message waits again as it did."""
        _state, send_after = restore
        self.archive.outbox_hold(outbox_id, send_after)

    def outbox_send_now(self, outbox_id):
        """Release a held message (or retry a failed one) at the next sync."""
        item = self._outbox_item(outbox_id)
        if item["state"] == "failed":
            self.archive.outbox_update(outbox_id, state="queued", error="",
                                       send_after=time.time())
        elif item["state"] == "queued":
            self.archive.outbox_update(outbox_id, send_after=time.time())

    def outbox_cancel(self, outbox_id) -> bool:
        """Drop a message that has not gone out yet. False when it is too
        late: it is with the server right now, or was sent. The check and
        the removal are one statement, so the answer cannot be wrong about a
        message a sync is taking at this moment."""
        return self.archive.outbox_drop_waiting(outbox_id)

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

    # -- remote content: senders the user always loads it for ---------------

    REMOTE_SENDERS_MAX = 2000

    def _remote_senders(self) -> list:
        try:
            found = json.loads(self.archive.meta("remote_senders") or "[]")
        except ValueError:
            return []
        return [a for a in found if isinstance(a, str)] if isinstance(found, list) else []

    @staticmethod
    def sender_address(rendered: RenderedMessage) -> str:
        """The address in From, lower case; "" when there is not exactly one."""
        found = [a for _n, a in getaddresses([rendered.sender or ""]) if a]
        return found[0].lower() if len(found) == 1 and "@" in found[0] else ""

    def remote_allowed(self, rendered: RenderedMessage) -> bool:
        """The user chose to always load remote content for this sender.
        The list is kept in the archive, encrypted like the mail."""
        addr = self.sender_address(rendered)
        return bool(addr) and addr in self._remote_senders()

    def allow_remote_sender(self, rendered: RenderedMessage) -> str:
        """Remember the sender of *rendered*; returns the address, or ""
        when the message has no single sender address to remember."""
        addr = self.sender_address(rendered)
        if addr:
            senders = [a for a in self._remote_senders() if a != addr] + [addr]
            self.archive.set_meta("remote_senders", json.dumps(
                senders[-self.REMOTE_SENDERS_MAX:]))
        return addr

    def forget_remote_senders(self) -> int:
        """Empty the list; returns how many senders were on it."""
        n = len(self._remote_senders())
        self.archive.set_meta("remote_senders", "[]")
        return n

    def body_for_view(self, rendered: RenderedMessage) -> str:
        """The mail body for the sanitising view, and nothing else.

        The header block (`headers_html`) never shares a document with it:
        the sanitizer keeps the mail's own CSS, and a style rule, an overlay
        or a negative margin in the body could hide the real From and draw
        a forged one in its place.
        """
        from cyletter.core.mime.render import text_to_html
        return text_to_html(rendered.text) if self.plain_text else rendered.html

    @staticmethod
    def headers_html(rendered: RenderedMessage) -> str:
        """Header block, a document of its own for a second sanitising view.

        Headers are escaped HTML inside a view, not a toolkit label: labels
        may guess rich text from '<' and a hostile sender could restyle them.
        """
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
                'width:100%%">%s</table>' % cells)

    @staticmethod
    def report_html(lines, problems) -> str:
        """The sync report as a document for a sanitising view: the lines
        that need attention first, then everything the run logged. Lines can
        quote servers and mail, so all of it is escaped."""
        def block(rows):
            return ('<pre style="white-space:pre-wrap;font-size:90%%">%s</pre>'
                    % _html.escape("\n".join(strip_controls(r) for r in rows)))
        out = []
        if problems:
            out.append("<h3>Problems (%d)</h3>%s" % (len(problems), block(problems)))
        else:
            out.append("<p>No problems in the last run.</p>")
        out.append("<h3>Everything the last run logged</h3>%s" % block(lines))
        return "".join(out)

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


class LoopThread:
    """One asyncio event loop on a thread of its own, for as long as the
    window lives. Every sync runs on it, so what a sync leaves open (the
    IMAP connection of an account) is still usable by the next one: a loop
    made per sync would take its connections with it."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.loop.set_exception_handler(logsetup_loop_exception)
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="cyletter-sync-loop")
        self._thread.start()

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def run(self, coro, timeout=None):
        """Run *coro* on the loop and wait for it (from any other thread)."""
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    def close(self):
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(5)
        if not self._thread.is_alive():
            self.loop.close()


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
