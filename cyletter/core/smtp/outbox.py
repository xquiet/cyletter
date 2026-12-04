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

from cyletter.core.imap import ImapError
from cyletter.core.textsafe import mask_addresses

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


INTERRUPTED = ("interrupted while it was being sent: it may or may not have "
               "gone out. Check your Sent folder or ask the recipient, then "
               "retry or delete it")


async def send_outbox(archive, account_id, sender, now=None) -> OutboxResult:
    """Send the due messages of an account.

    The caller is the only sender of this profile for the duration (the
    application holds the profile's sync lock). Each message is claimed
    before SMTP sees it (state "sending"), so a cancel or an edit from the
    window cannot be told "not sent" about a message that is on the wire.
    A row found in "sending" at the start was left by a run that died:
    whether SMTP took it is unknown, and it is neither sent again nor
    dropped but marked failed for the user to decide.
    """
    result = OutboxResult()
    now = time.time() if now is None else now
    for item in archive.outbox_items(account_id, state="sending"):
        log.error("outbox %d: left half sent by an interrupted run", item["id"])
        archive.outbox_update(item["id"], state="failed", error=INTERRUPTED)
        result.failed.append((item["id"], INTERRUPTED))
    for item in archive.outbox_items(account_id, state="queued"):
        if item["send_after"] > now:
            log.info("outbox %d held for %s", item["id"],
                     describe_wait(item["send_after"] - now))
            result.held.append((item["id"], item["send_after"]))
            continue
        # The list is a snapshot: the user may have cancelled this one or
        # taken it back for editing while an earlier message was on the wire.
        if not archive.outbox_claim(item["id"], now):
            log.info("outbox %d: cancelled or held meanwhile, not sent", item["id"])
            continue
        raw = archive.outbox_raw(item["id"])
        log.info("outbox %d: sending, %d recipient(s), %d bytes", item["id"],
                 len(item["rcpts"]), len(raw))
        try:
            refused = await sender.send(item["mail_from"], item["rcpts"], raw)
        except SmtpTemporary as exc:
            log.warning("outbox %d deferred: %s", item["id"], mask_addresses(exc))
            archive.outbox_update(item["id"], state="queued", error=str(exc),
                                  attempt=True)
            result.deferred = str(exc)
            return result
        except SmtpPermanent as exc:
            log.error("outbox %d failed: %s", item["id"], mask_addresses(exc))
            archive.outbox_update(item["id"], state="failed", error=str(exc),
                                  attempt=True)
            result.failed.append((item["id"], str(exc)))
            continue
        except BaseException:
            # anything else (a bug, a cancelled task): the server may have
            # the message or not, and the row must not stay claimed
            log.error("outbox %d: sending broke off", item["id"])
            archive.outbox_update(item["id"], state="failed", error=INTERRUPTED,
                                  attempt=True)
            raise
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
