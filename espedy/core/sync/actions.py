# SPDX-License-Identifier: GPL-3.0-or-later
"""User actions on stored mail: applied locally at once, queued for the server.

Mirrored (IMAP) messages get an entry in the pending_op queue; push_ops()
replays it on the next connection. Local-only messages change locally only.
"""


class ActionError(Exception):
    pass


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


def move_message(archive, message_id, dest_folder_id):
    folder_id, uid, _flags, src = _locate(archive, message_id)
    dest = archive.folder_info(dest_folder_id)
    if dest is None:
        raise ActionError("no such destination folder")
    if folder_id == dest_folder_id:
        return
    with archive.transaction():
        if src["kind"] == "local" and dest["kind"] == "local":
            archive.move_local(message_id, dest_folder_id)
        elif (src["kind"] == "imap" and dest["kind"] == "imap"
              and src["account_id"] == dest["account_id"]
              and uid is not None and src["remote_name"] and dest["remote_name"]):
            archive.queue_op(src["account_id"], "move", {
                "folder": src["remote_name"], "uidvalidity": src["uidvalidity"],
                "uid": uid, "dest": dest["remote_name"]})
            archive.delete_message(message_id)
        else:
            raise ActionError("moving between local and server folders or "
                              "between accounts is not supported yet")


def delete_message(archive, message_id) -> str:
    """Trash a server message (permanent delete if already in Trash).

    Returns "trashed", "deleted" or "deleted-local".
    """
    folder_id, uid, _flags, info = _locate(archive, message_id)
    if info["kind"] != "imap" or uid is None:
        archive.delete_message(message_id)
        return "deleted-local"
    trash = archive.special_folder(info["account_id"], "trash")
    if trash is not None and trash != folder_id:
        move_message(archive, message_id, trash)
        return "trashed"
    with archive.transaction():
        archive.queue_op(info["account_id"], "delete", {
            "folder": info["remote_name"], "uidvalidity": info["uidvalidity"],
            "uid": uid})
        archive.delete_message(message_id)
    return "deleted"
