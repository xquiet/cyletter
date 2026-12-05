# SPDX-License-Identifier: GPL-3.0-or-later
"""User actions on stored mail: applied locally at once, queued for the server.

Mirrored (IMAP) messages get an entry in the pending_op queue; push_ops()
replays it on the next connection. Local-only messages change locally only.
"""


class ActionError(Exception):
    pass


class ServerRemovalNeeded(ActionError):
    """Moving server mail into a local archive removes it from the server:
    the caller has to ask first and pass ``remove_from_server=True``."""


def _flags_str(flags):
    return " ".join(sorted(set(flags)))


def _locate(archive, message_id):
    loc = archive.message_location(message_id)
    if loc is None:
        raise ActionError("no such message: %s" % message_id)
    folder_id, uid, flags = loc
    info = archive.folder_info(folder_id)
    return folder_id, uid, (flags or "").split(), info


def set_flags(archive, message_id, add=(), remove=()):
    folder_id, uid, flags, info = _locate(archive, message_id)
    new = (set(flags) | set(add)) - set(remove)
    if new == set(flags):
        return
    with archive.transaction():
        archive.set_flags_local(message_id, _flags_str(new))
        if info["kind"] == "imap" and uid is not None:
            if info["remote_name"] is None:
                raise ActionError("folder has no server name")
            ctx = {"folder": info["remote_name"], "uidvalidity": info["uidvalidity"],
                   "uid": uid}
            if set(add) - set(flags):
                archive.queue_op(info["account_id"], "flags", dict(
                    ctx, mode="+FLAGS", flags=sorted(set(add) - set(flags))))
            if set(remove) & set(flags):
                archive.queue_op(info["account_id"], "flags", dict(
                    ctx, mode="-FLAGS", flags=sorted(set(remove) & set(flags))))


def mark_read(archive, message_id, read=True):
    if read:
        set_flags(archive, message_id, add=["\\Seen"])
    else:
        set_flags(archive, message_id, remove=["\\Seen"])


def mark_flagged(archive, message_id, flagged=True):
    if flagged:
        set_flags(archive, message_id, add=["\\Flagged"])
    else:
        set_flags(archive, message_id, remove=["\\Flagged"])


def _route(archive, message_id, dest_folder_id, verb):
    """Check a move or copy; return (folder_id, uid, src, dest, on_server)."""
    folder_id, uid, _flags, src = _locate(archive, message_id)
    dest = archive.folder_info(dest_folder_id)
    if dest is None:
        raise ActionError("no such destination folder")
    if src["kind"] == "local" and dest["kind"] == "local":
        return folder_id, uid, src, dest, False
    if dest["kind"] == "local" and verb == "copying":
        # server mail into a local archive: the bytes are copied, the server
        # keeps its message, nothing is queued
        return folder_id, uid, src, dest, False
    if (src["kind"] == "imap" and dest["kind"] == "imap"
            and src["account_id"] == dest["account_id"]
            and uid is not None and src["remote_name"] and dest["remote_name"]):
        return folder_id, uid, src, dest, True
    raise ActionError("%s into a server folder of another account or from a "
                      "local archive is not supported yet" % verb)


def removes_from_server(archive, message_id, dest_folder_id) -> bool:
    """A move of this message to that folder takes it off its server."""
    loc = archive.message_location(message_id)
    dest = archive.folder_info(dest_folder_id)
    if loc is None or dest is None:
        return False
    return archive.folder_info(loc[0])["kind"] == "imap" and dest["kind"] == "local"


def move_message(archive, message_id, dest_folder_id, remove_from_server=False):
    """Move a message; returns None, or for server mail moved into a local
    archive what happened to the server copy (see `delete_message`).

    That move stores the bytes locally and then deletes on the server like a
    normal delete (Trash when the account has one), in one transaction. It is
    refused with `ServerRemovalNeeded` unless *remove_from_server* is set.
    """
    loc = archive.message_location(message_id)
    if loc is not None and loc[0] == dest_folder_id:
        return
    if removes_from_server(archive, message_id, dest_folder_id):
        if not remove_from_server:
            raise ServerRemovalNeeded(
                "moving this message to a local archive removes it from the "
                "server")
        with archive.transaction():
            archive.add_message(dest_folder_id, archive.raw_message(message_id),
                                flags=loc[2] or "")
            return delete_message(archive, message_id)
    folder_id, uid, src, dest, on_server = _route(
        archive, message_id, dest_folder_id, "moving")
    with archive.transaction():
        if not on_server:
            archive.move_local(message_id, dest_folder_id)
        else:
            archive.queue_op(src["account_id"], "move", {
                "folder": src["remote_name"], "uidvalidity": src["uidvalidity"],
                "uid": uid, "dest": dest["remote_name"]})
            archive.delete_message(message_id)


def copy_message(archive, message_id, dest_folder_id) -> str:
    """Copy a message into another folder of its account or a local archive.

    Local folders get the copy at once ("copied"). A server copy is queued
    ("queued"): the next sync pulls it down with the UID the server gave it,
    so no local row is made now that the sync would duplicate.
    """
    folder_id, uid, src, dest, on_server = _route(
        archive, message_id, dest_folder_id, "copying")
    if folder_id == dest_folder_id:
        raise ActionError("the message is already in that folder")
    if not on_server:
        flags = archive.message_location(message_id)[2] or ""
        archive.add_message(dest_folder_id, archive.raw_message(message_id),
                            flags=flags)
        return "copied"
    archive.queue_op(src["account_id"], "copy", {
        "folder": src["remote_name"], "uidvalidity": src["uidvalidity"],
        "uid": uid, "dest": dest["remote_name"]})
    return "queued"


def delete_outcome(archive, message_id) -> str:
    """What `delete_message` would do, without doing it: "trashed" (it can
    be taken back from the Trash), "deleted" or "deleted-local" (gone)."""
    folder_id, uid, _flags, info = _locate(archive, message_id)
    if info["kind"] != "imap" or uid is None:
        return "deleted-local"
    trash = archive.special_folder(info["account_id"], "trash")
    return "trashed" if trash is not None and trash != folder_id else "deleted"


def delete_message(archive, message_id) -> str:
    """Trash a server message (permanent delete if already in Trash).

    Returns "trashed", "deleted" or "deleted-local".
    """
    folder_id, uid, _flags, info = _locate(archive, message_id)
    outcome = delete_outcome(archive, message_id)
    if outcome == "deleted-local":
        archive.delete_message(message_id)
        return outcome
    if outcome == "trashed":
        move_message(archive, message_id,
                     archive.special_folder(info["account_id"], "trash"))
        return outcome
    with archive.transaction():
        archive.queue_op(info["account_id"], "delete", {
            "folder": info["remote_name"], "uidvalidity": info["uidvalidity"],
            "uid": uid})
        archive.delete_message(message_id)
    return "deleted"


def mark_junk(archive, message_id):
    """Move a server message to the Junk folder of its account. The move is
    what tells the server it is spam; no flag is set."""
    folder_id, uid, _flags, info = _locate(archive, message_id)
    if info["kind"] != "imap" or uid is None:
        raise ActionError("only mail on a server can be marked as spam")
    junk = archive.special_folder(info["account_id"], "junk")
    if junk is None:
        raise ActionError("this account has no Junk folder")
    if junk == folder_id:
        raise ActionError("this message is already in the Junk folder")
    move_message(archive, message_id, junk)


DRAFT_FLAGS = ("\\Draft", "\\Seen")


def save_draft(archive, account_id, raw: bytes) -> int:
    """Keep *raw* in the account's Drafts folder; returns the message id.

    The row is there at once, without a UID. The queued "append" uploads it
    and removes the row, and the pull that follows brings it back with the UID
    the server gave it. Deleting the row before that cancels the upload.
    """
    folder_id = archive.special_folder(account_id, "drafts")
    info = archive.folder_info(folder_id) if folder_id is not None else None
    if info is None or info["kind"] != "imap" or not info["remote_name"]:
        raise ActionError("this account has no Drafts folder yet (sync first)")
    with archive.transaction():
        mid = archive.add_message(folder_id, raw, flags=_flags_str(DRAFT_FLAGS))
        archive.queue_op(account_id, "append", {
            "folder": info["remote_name"], "message_id": mid,
            "flags": sorted(DRAFT_FLAGS)})
    return mid
