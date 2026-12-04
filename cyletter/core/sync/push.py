# SPDX-License-Identifier: GPL-3.0-or-later
"""Replay the pending_op queue against the server.

Connection-level failures propagate and leave the queue intact, and so does a
reply that makes no sense (ProtocolError): the connection is out of step and
nothing can be said about the ops. Only a command the server refuses with NO
or BAD (message already gone, folder renamed) drops that one op, which is
reported. The local copy is then ahead of the server, so the folder's saved
MODSEQ is forgotten and the following pull compares the folder in full, which
restores the server's truth. An op whose folder changed UIDVALIDITY is dropped
as stale: its UID means nothing.

A delete, or a move on a server without MOVE, needs UID EXPUNGE. Without
UIDPLUS the op is dropped before anything is sent, so a message is never left
copied and flagged \\Deleted halfway.

An "append" uploads a message that exists only here (a saved draft, no UID)
and removes the local row, which the pull brings back with its UID. If the row
is gone the user deleted the draft and nothing is uploaded; if the server
refuses the upload the row stays, so the text is not lost.
"""

import logging
from dataclasses import dataclass, field

from cyletter.core.imap import ImapCommandError
from cyletter.core.textsafe import mask_addresses

log = logging.getLogger(__name__)


@dataclass
class PushResult:
    done: int = 0
    dropped: list = field(default_factory=list)   # (kind, reason)
    sent_copies: int = 0


def _compare_in_full(archive, account_id, remote_name):
    """Forget the saved MODSEQ of a folder whose op was dropped: an
    incremental pull only hears what changed on the server and would never
    notice that the local copy differs."""
    fid = archive.folder_by_remote(account_id, remote_name)
    if fid is None:
        return
    uidvalidity, modseq = archive.folder_sync_state(fid)
    if modseq is not None:
        archive.set_folder_sync_state(fid, uidvalidity, None)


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
            elif "UIDPLUS" not in client.capabilities and (
                    kind == "delete"
                    or kind == "move" and "MOVE" not in client.capabilities):
                log.warning("change %d (%s) dropped: server lacks UIDPLUS", op_id, kind)
                result.dropped.append((kind, "server lacks UIDPLUS"))
                _compare_in_full(archive, account_id, p["folder"])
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
        except ImapCommandError as exc:
            log.warning("change %d (%s) dropped: %s", op_id, kind, mask_addresses(exc))
            result.dropped.append((kind, str(exc)))
            current = None          # server state uncertain: reselect next time
            if kind != "append":    # a refused upload keeps its local row
                _compare_in_full(archive, account_id, p["folder"])
        archive.delete_op(op_id)
    if result.done or result.dropped:
        log.info("pushed %d change(s), dropped %d", result.done, len(result.dropped))
    return result
