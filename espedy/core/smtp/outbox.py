# SPDX-License-Identifier: GPL-3.0-or-later
"""Deliver the outbox through SMTP and file Sent copies on the IMAP server.

A message is never sent twice: once SMTP accepted it the row moves to state
'sent' (or disappears) before anything else can fail. 'failed' rows wait for
the user (retry or delete). Temporary errors stop the run and keep the queue.
Rows held for later (send_after in the future) are left alone until they fall
due, so the user can still cancel them.
"""

import logging
import time
from dataclasses import dataclass, field

from espedy.core.imap import ImapError
from espedy.core.textsafe import mask_addresses

from .client import SmtpPermanent, SmtpTemporary

log = logging.getLogger(__name__)


@dataclass
class OutboxResult:
    sent: int = 0
    failed: list = field(default_factory=list)     # (outbox_id, reason)
    deferred: str | None = None                    # temporary error that stopped us
    warnings: list = field(default_factory=list)
    held: list = field(default_factory=list)       # (outbox_id, send_after) not due yet


def describe_wait(seconds) -> str:
    """'45 s', '3 min', '2 h 5 min': how long until a held message goes out."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return "%d s" % seconds
    minutes = (seconds + 59) // 60
    if minutes < 60:
        return "%d min" % minutes
    return "%d h %d min" % divmod(minutes, 60)


async def send_outbox(archive, account_id, sender, now=None) -> OutboxResult:
    result = OutboxResult()
    now = time.time() if now is None else now
    for item in archive.outbox_items(account_id, state="queued"):
        if item["send_after"] > now:
            log.info("outbox %d held for %s", item["id"],
                     describe_wait(item["send_after"] - now))
            result.held.append((item["id"], item["send_after"]))
            continue
        # The list is a snapshot and the user may have cancelled this one
        # from another connection while an earlier message was on the wire.
        if not any(i["id"] == item["id"] for i in
                   archive.outbox_items(account_id, state="queued")):
            log.info("outbox %d: cancelled meanwhile, not sent", item["id"])
            continue
        raw = archive.outbox_raw(item["id"])
        log.info("outbox %d: sending, %d recipient(s), %d bytes", item["id"],
                 len(item["rcpts"]), len(raw))
        try:
            refused = await sender.send(item["mail_from"], item["rcpts"], raw)
        except SmtpTemporary as exc:
            log.warning("outbox %d deferred: %s", item["id"], mask_addresses(exc))
            archive.outbox_update(item["id"], error=str(exc), attempt=True)
            result.deferred = str(exc)
            return result
        except SmtpPermanent as exc:
            log.error("outbox %d failed: %s", item["id"], mask_addresses(exc))
            archive.outbox_update(item["id"], state="failed", error=str(exc),
                                  attempt=True)
            result.failed.append((item["id"], str(exc)))
            continue
        log.info("outbox %d accepted", item["id"])
        if refused:
            log.warning("outbox %d: %d recipient(s) refused", item["id"], len(refused))
            result.warnings.append((item["id"], "refused: %s" % ", ".join(refused)))
        sent_folder = archive.special_folder(account_id, "sent")
        info = archive.folder_info(sent_folder) if sent_folder else None
        if getattr(sender, "saves_sent_copy", False):
            archive.outbox_delete(item["id"])       # the provider files Sent itself
        elif info and info["kind"] == "imap" and info["remote_name"]:
            archive.outbox_update(item["id"], state="sent", attempt=True)
        else:
            archive.outbox_delete(item["id"])
        result.sent += 1
    return result


async def append_sent_copies(archive, account_id, client) -> int:
    """APPEND sent messages to the server's Sent folder; return how many."""
    done = 0
    sent_folder = archive.special_folder(account_id, "sent")
    info = archive.folder_info(sent_folder) if sent_folder else None
    for item in archive.outbox_items(account_id, state="sent"):
        if not (info and info["remote_name"]):
            archive.outbox_delete(item["id"])
            continue
        try:
            await client.append(info["remote_name"], archive.outbox_raw(item["id"]),
                                flags=["\\Seen"], encoded=True)
            log.info("outbox %d: Sent copy filed in %r", item["id"], info["remote_name"])
            done += 1
        except ImapError as exc:
            # the mail is out; losing the filed copy beats a resend
            log.warning("outbox %d: Sent copy lost: %s", item["id"], mask_addresses(exc))
        archive.outbox_delete(item["id"])
    return done
