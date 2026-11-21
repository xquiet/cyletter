# SPDX-License-Identifier: GPL-3.0-or-later
"""Replay the pending_op queue against the server.

Connection-level failures propagate and leave the queue intact. A command the
server refuses (message already gone, folder renamed) drops that one op, which
is reported; the following pull restores the server's truth locally. An op
whose folder changed UIDVALIDITY is dropped as stale: its UID means nothing.

An "append" uploads a message that exists only here (a saved draft, no UID)
and removes the local row, which the pull brings back with its UID. If the row
is gone the user deleted the draft and nothing is uploaded; if the server
refuses the upload the row stays, so the text is not lost.
"""

import logging
from dataclasses import dataclass, field

from espedy.core.imap import ImapError
from espedy.core.textsafe import mask_addresses

log = logging.getLogger(__name__)


@dataclass
class PushResult:
    done: int = 0
    dropped: list = field(default_factory=list)   # (kind, reason)
    sent_copies: int = 0


async def push_ops(archive, account_id, client) -> PushResult:
    result = PushResult()
    current = None
    current_uv = None
    for op_id, _acc, kind, p in archive.pending_ops(account_id):
        try:
            if current != p["folder"]:
                sel = await client.select(p["folder"], encoded=True)
                current, current_uv = p["folder"], sel.uidvalidity
            if p.get("uidvalidity") not in (None, current_uv):
                log.warning("change %d (%s) dropped: UIDVALIDITY changed", op_id, kind)
                result.dropped.append((kind, "stale: UIDVALIDITY changed"))
            elif kind == "append":
                mid = p["message_id"]
                loc = archive.message_location(mid)
                info = archive.folder_info(loc[0]) if loc else None
                if (loc is None or loc[1] is not None or info is None
                        or info["remote_name"] != p["folder"]):
                    log.debug("change %d: local message gone, nothing to upload", op_id)
                else:
                    await client.append(p["folder"], archive.raw_message(mid),
                                        flags=p.get("flags") or [], encoded=True)
                    archive.delete_message(mid)
                    result.done += 1
                    log.debug("change %d (append) uploaded", op_id)
            else:
                uid = str(p["uid"])
                if kind == "flags":
                    await client.uid_store(uid, p["mode"], p["flags"])
                elif kind == "move":
                    await client.uid_move(uid, p["dest"], encoded=True)
                elif kind == "copy":
                    await client.uid_copy(uid, p["dest"], encoded=True)
                elif kind == "delete":
                    await client.uid_store(uid, "+FLAGS", ["\\Deleted"])
                    await client.uid_expunge(uid)
                else:
                    log.warning("change %d dropped: unknown operation %r", op_id, kind)
                    result.dropped.append((kind, "unknown operation"))
                    archive.delete_op(op_id)
                    continue
                result.done += 1
                log.debug("change %d (%s) of UID %s pushed", op_id, kind, uid)
        except ImapError as exc:
            log.warning("change %d (%s) dropped: %s", op_id, kind, mask_addresses(exc))
            result.dropped.append((kind, str(exc)))
            current = None          # server state uncertain: reselect next time
        archive.delete_op(op_id)
    if result.done or result.dropped:
        log.info("pushed %d change(s), dropped %d", result.done, len(result.dropped))
    return result
