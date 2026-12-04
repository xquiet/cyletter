# SPDX-License-Identifier: GPL-3.0-or-later
"""Mirror IMAP folders into an Archive.

Download only: server state wins. Each folder is synced with QRESYNC when the
server offers it and we hold a saved (UIDVALIDITY, HIGHESTMODSEQ), with
CONDSTORE CHANGEDSINCE otherwise, and with a full flag comparison as the last
resort. Folder state is saved only after the folder finished, so an
interrupted run is repeated from the old state; every step is idempotent.

A UIDVALIDITY change discards the cached copies of that folder and downloads
it again (the server is the source of truth for mirrored folders).

A folder filled from empty gets only its newest WINDOW messages; the UID of
the oldest one is kept as the folder's fetch floor and later runs download
nothing below it. ``fetch_older`` moves the floor down on request. A floor
of None means nothing older is left out.
"""

import logging
import time
from dataclasses import dataclass

from cyletter.core.imap import ImapCommandError, ProtocolError
from cyletter.core.textsafe import mask_addresses

from .push import push_ops

log = logging.getLogger(__name__)

SPECIAL_USE = {
    "\\sent": "sent", "\\drafts": "drafts", "\\trash": "trash",
    "\\junk": "junk", "\\archive": "archive", "\\all": "all",
    "\\flagged": "flagged",
}
BATCH = 20
WINDOW = 25
# A SEARCH reply is one line, and the client caps a line at 1 MiB (about
# 150,000 UIDs). Above this many messages the UIDs are listed with FETCH,
# one short line each.
SEARCH_MAX = 50_000


@dataclass
class FolderResult:
    name: str
    added: int = 0
    removed: int = 0
    flags_changed: int = 0
    reset: bool = False
    skipped: bool = False
    error: str = ""                 # why the server refused this folder


def _flags(value) -> str:
    return " ".join(sorted(str(f) for f in (value or [])))


def _modseq(d):
    v = d.get("MODSEQ")
    if not (isinstance(v, list) and v):
        return None
    return _number(v[0], "MODSEQ")


def _number(value, what) -> int:
    """Server data used as a number; anything else is a ProtocolError, like
    every malformed reply, and never another exception type."""
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ProtocolError("malformed %s in server response" % what) from None


async def _list_uids(client, sel, lo=1, hi=None) -> set[int]:
    """UIDs of the selected folder from *lo* to *hi* (None: the newest).

    Never the whole folder when a part will do: the reply grows with what
    is asked for, and a folder synced from a fetch floor only needs the
    UIDs above it.
    """
    if hi is not None and hi < lo:
        return set()
    span = "%d:%s" % (lo, "*" if hi is None else hi)
    if sel.exists > SEARCH_MAX:
        uids = await client.uid_fetch(span, "UID")
    else:
        uids = await client.uid_search("UID " + span)
    # "n:*" always answers with the newest message, also when it is below n
    return {u for u in uids if u >= lo and (hi is None or u <= hi)}


def _special_use(info):
    if info.name.upper() == "INBOX":
        return "inbox"
    for a in info.attributes:
        if a.lower() in SPECIAL_USE:
            return SPECIAL_USE[a.lower()]
    return None


def _ensure_folder(archive, account_id, info):
    """Map an IMAP folder to an archive folder, creating missing parents."""
    fid = archive.folder_by_remote(account_id, info.raw_name)
    if fid is not None:
        # the role can change later (a folder made the Trash on the server)
        special = _special_use(info)
        if archive.folder_info(fid)["special_use"] != special:
            log.info("%r: special use is now %s", info.name, special)
            with archive.transaction():
                archive._conn.execute(
                    "UPDATE folder SET special_use = ? WHERE id = ?",
                    (special, fid))
        return fid
    delimiter = info.delimiter if isinstance(info.delimiter, str) else None
    parts = info.name.split(delimiter) if delimiter else [info.name]
    parent = None
    for part in parts[:-1]:
        existing = archive.folder_child(account_id, parent, part)
        parent = existing if existing is not None else \
            archive.add_folder(account_id, part, parent)
    last = archive.folder_child(account_id, parent, parts[-1])
    if last is not None:
        with archive.transaction():
            archive._conn.execute(
                "UPDATE folder SET remote_name = ?, special_use = ? WHERE id = ?",
                (info.raw_name, _special_use(info), last))
        return last
    return archive.add_folder(account_id, parts[-1], parent,
                              _special_use(info), info.raw_name)


class SyncReport(dict):
    """``{folder name: FolderResult}`` plus ``.push`` (the PushResult) and
    ``.pruned`` (paths of the local folders removed because the server no
    longer has them)."""
    push = None

    def __init__(self):
        super().__init__()
        self.pruned = []


def prune_folders(archive, account_id, listed) -> list:
    """Remove the local copies of folders the server no longer lists.

    The server wins for mirrored mail: a folder deleted or renamed there
    goes away here like an expunged message does (a renamed one comes back
    under its new name). What the server never had is kept: a message
    without a UID (a draft waiting to be uploaded) stays, in its folder.
    A folder with folders below it that still exist stays as a plain node.

    *listed*: the server names LIST returned as existing. Nothing is removed
    when that would be every folder known here: such a listing is more
    likely another server or a broken reply than a mailbox emptied in one go.
    Returns the paths removed or emptied.
    """
    known = archive.remote_folders(account_id)
    gone = [(fid, remote) for fid, remote in known if remote not in listed]
    if not gone:
        return []
    if len(gone) == len(known):
        log.warning("account %d: none of the %d known folder(s) is listed by "
                    "the server; nothing removed", account_id, len(known))
        return []
    paths = {fid: path for fid, path, _su, _n in archive.folder_paths(account_id)}
    removed = []
    for fid, _remote in gone:
        archive.clear_folder(fid, keep_unsynced=True)
        kept = archive.folder_signature(fid)[0]
        if kept:
            # mail the server never had: the folder stays to hold it
            log.warning("%r: gone on the server; %d message(s) not yet "
                        "uploaded kept here", paths.get(fid), kept)
            archive.set_folder_sync_state(fid, None, None)
        elif len(archive.folder_subtree(fid)) > 1:
            archive.detach_folder(fid)
        else:
            archive.delete_folder(fid)
        removed.append(paths.get(fid, "?"))
        log.info("%r: removed here, the server no longer has it", paths.get(fid))
    while True:                         # parents left with nothing below them
        empty = archive.empty_containers(account_id)
        if not empty:
            break
        for fid in empty:
            archive.delete_folder(fid)
    return removed


def touched_folders(archive, account_id) -> set:
    """Server names of the folders the queued work will change: the folder
    and the destination of every pending op, and Sent when a sent message
    waits for its copy there."""
    names = set()
    for _op, _acc, _kind, p in archive.pending_ops(account_id):
        names.update(n for n in (p.get("folder"), p.get("dest")) if n)
    if archive.outbox_items(account_id, state="sent"):
        sent = archive.special_folder(account_id, "sent")
        info = archive.folder_info(sent) if sent else None
        if info and info["remote_name"]:
            names.add(info["remote_name"])
    return names


async def sync_account(archive, account_id, client, *, batch=BATCH, only=None,
                       push=True, window=WINDOW, changed_only=False):
    """Push queued changes, then pull every selectable folder.

    *changed_only*: pull only the folders the queued work touches
    (`touched_folders`) and the inbox, for a quick sync after a user action.
    """
    results = SyncReport()
    started = time.monotonic()
    log.info("account %d: %ssync started", account_id,
             "quick " if changed_only else "")
    # read before the push empties the queue
    touched = touched_folders(archive, account_id) if changed_only else None
    if push:
        results.push = await push_ops(archive, account_id, client)
        from cyletter.core.smtp import append_sent_copies
        results.push.sent_copies = await append_sent_copies(
            archive, account_id, client)
    folders = await client.list_folders()
    if only is None and touched is None and folders:
        # a full run with a real listing: what is not in it is gone
        results.pruned = prune_folders(archive, account_id, {
            f.raw_name for f in folders
            if not any(a.lower() == "\\nonexistent" for a in f.attributes)})
    # INBOX first: it is what the user looks at while the rest syncs
    folders.sort(key=lambda f: f.name.upper() != "INBOX")
    for info in folders:
        if any(a.lower() in ("\\noselect", "\\nonexistent")
               for a in info.attributes):
            continue
        if only is not None and info.name not in only:
            continue
        if touched is not None and info.raw_name not in touched \
                and info.name.upper() != "INBOX":
            continue
        fid = _ensure_folder(archive, account_id, info)
        try:
            results[info.name] = await sync_folder(
                archive, fid, client, info.name, batch=batch, window=window,
                raw_name=info.raw_name)
        except ImapCommandError as exc:
            # The server refused this one folder (no permission, gone since
            # LIST): the others still sync. Its state was not saved, so the
            # next run tries it again. A lost link or a garbled reply is not
            # caught here and stops the account.
            log.warning("%r: skipped, the server refused: %s", info.name,
                        mask_addresses(exc))
            results[info.name] = FolderResult(info.name, skipped=True,
                                              error=str(exc))
    log.info("account %d: sync finished, %d folder(s) in %.1f s", account_id,
             len(results), time.monotonic() - started)
    return results


def _pending_uids(archive, folder_id):
    """UIDs of this folder with a change of the user still in the queue:
    ``(flags changed, moved or deleted)``.

    The push empties the queue before the pull, but the window stays usable
    during a sync: what the user does meanwhile is applied here at once and
    queued. The server does not know it yet, so the pull must not "correct"
    it back (un-read a message just read, download again one just deleted).
    """
    info = archive.folder_info(folder_id)
    flagged, removed = set(), set()
    if info is None or not info["remote_name"]:
        return flagged, removed
    for _op, _acc, kind, p in archive.pending_ops(info["account_id"]):
        if p.get("folder") != info["remote_name"] or "uid" not in p:
            continue
        if kind == "flags":
            flagged.add(p["uid"])
        elif kind in ("move", "delete"):
            removed.add(p["uid"])
    return flagged, removed


async def sync_folder(archive, folder_id, client, name, *, batch=BATCH,
                      window=WINDOW, raw_name=None):
    """*window*: how many messages a folder filled from empty gets (None: all).
    *raw_name*: the name as the server sent it, selected instead of *name*."""
    res = FolderResult(name)
    started = time.monotonic()

    async def select(**kw):
        if raw_name is not None:
            return await client.select(raw_name, encoded=True, **kw)
        return await client.select(name, **kw)
    saved_uv, saved_ms = archive.folder_sync_state(folder_id)
    local = archive.local_messages(folder_id)
    floor = archive.folder_floor(folder_id)
    caps = client.capabilities
    use_qresync = ("QRESYNC" in caps and saved_uv is not None
                   and saved_ms is not None and local is not None)
    if "CONDSTORE" in caps:
        wanted = ["CONDSTORE"] + (["QRESYNC"] if "QRESYNC" in caps else [])
        await client.enable(*wanted)

    if use_qresync and "QRESYNC" in client.enabled:
        sel = await select(qresync=(saved_uv, saved_ms))
    else:
        use_qresync = False
        sel = await select()

    if saved_uv is not None and sel.uidvalidity != saved_uv:
        log.warning("%r: UIDVALIDITY changed from %s to %s, downloading again",
                    name, saved_uv, sel.uidvalidity)
        archive.clear_folder(folder_id, keep_unsynced=True)
        archive.set_folder_sync_state(folder_id, sel.uidvalidity, None)
        local, saved_ms, use_qresync, floor = {}, None, False, None
        res.reset = True
        if sel.changed or sel.vanished:     # resync data refers to old state
            sel = await select()

    track_modseq = sel.highestmodseq is not None and not sel.nomodseq
    new_uids: set[int] = set()
    listed = False                  # this path listed the UIDs from the floor up
    held_back = False               # a server change was not applied, see below
    old_floor = floor               # as stored: clear_folder reset it too

    path = ("QRESYNC" if use_qresync else "full listing" if sel.exists and not local
            else "CONDSTORE" if sel.exists and track_modseq and saved_ms is not None
            and not res.reset else "flag comparison" if sel.exists else "empty")
    if use_qresync:
        gone = [u for u in sel.vanished if u in local]
        archive.delete_by_uids(folder_id, gone)
        res.removed += len(gone)
        waiting = _pending_uids(archive, folder_id)[0]
        with archive.transaction():     # one commit, not one per message
            for d in sel.changed:
                uid = _number(d.get("UID"), "UID")
                if uid in waiting:
                    held_back = True
                elif uid in local:
                    res.flags_changed += _apply_flags(archive, folder_id, uid,
                                                      d, local)
                else:
                    new_uids.add(uid)
    elif sel.exists and not local:
        # Nothing cached yet (first sync or after a reset): one listing is
        # enough, flags arrive together with each message body.
        if floor is None and window and sel.exists > window:
            # only the newest *window* messages, asked for by position
            new_uids = set(await client.uid_search(
                "%d:*" % (sel.exists - window + 1)))
            floor = min(new_uids, default=None)
        else:
            new_uids = await _list_uids(client, sel, floor or 1)
            listed = True
    elif sel.exists:
        lo = floor or 1
        server_uids = await _list_uids(client, sel, lo)
        listed = True
        gone = [u for u in local if u >= lo and u not in server_uids]
        archive.delete_by_uids(folder_id, gone)
        res.removed += len(gone)
        for u in gone:
            del local[u]
        items = "FLAGS MODSEQ" if track_modseq else "FLAGS"
        since = saved_ms if (track_modseq and saved_ms is not None
                             and not res.reset) else None
        flags_now = await client.uid_fetch("%d:*" % (floor or 1), items,
                                           changed_since=since)
        waiting = _pending_uids(archive, folder_id)[0]
        with archive.transaction():     # one commit, not one per message
            for uid, d in flags_now.items():
                if uid in waiting:
                    held_back = True
                elif uid in local:
                    res.flags_changed += _apply_flags(archive, folder_id, uid,
                                                      d, local)
        new_uids |= server_uids - set(local)
    else:
        archive.delete_by_uids(folder_id, list(local))
        res.removed += len(local)
        local = {}
        floor = None                    # nothing at all left on the server

    # Anything above our highest known UID is new. A listing already has
    # it; QRESYNC reports it too, so the server is asked again only when
    # its UIDNEXT says there is something (or does not say).
    top = max(local, default=0)
    if use_qresync and sel.exists and (sel.uidnext is None
                                       or sel.uidnext > top + 1):
        tail = await client.uid_fetch("%d:*" % (top + 1), "UID")
        new_uids |= {u for u in tail if u > top}
    new_uids -= set(local)

    if floor is not None and listed and len(new_uids | set(local)) >= sel.exists:
        # Everything the folder holds seems to be at or above the floor.
        # Mail that arrived after SELECT would look the same, so the part
        # below is asked for before the floor is given up.
        if not await _list_uids(client, sel, 1, floor - 1):
            floor = None                # nothing older left on the server
    if floor is not None:
        new_uids = {u for u in new_uids if u >= floor}
    if floor != old_floor:              # before downloading: a rerun keeps it
        log.info("%r: fetch floor %s -> %s", name, old_floor, floor)
        archive.set_folder_floor(folder_id, floor)

    # not what the user just moved away or deleted here (still in the queue)
    removed_here = _pending_uids(archive, folder_id)[1]
    if new_uids & removed_here:
        held_back = True
        new_uids -= removed_here
    res.added += await _download(archive, folder_id, client,
                                 sorted(new_uids, reverse=True), batch,
                                 track_modseq)

    # What was held back for a queued change is not recorded as seen: with
    # no saved MODSEQ the next sync, after the change is pushed, compares
    # this folder in full and takes whatever the server then says.
    archive.set_folder_sync_state(
        folder_id, sel.uidvalidity,
        sel.highestmodseq if track_modseq and not held_back else None)
    log.info("%r: %s, +%d -%d, %d flag change(s), %.1f s", name, path, res.added,
             res.removed, res.flags_changed, time.monotonic() - started)
    return res


async def fetch_older(archive, folder_id, client, name, *, count=WINDOW,
                      batch=BATCH):
    """Download up to *count* (None: all) messages below the fetch floor.

    The folder is selected by its stored server name; *name* labels the
    result. Returns a FolderResult; ``skipped`` when the folder's UIDVALIDITY changed
    on the server, which only a full sync_folder can sort out.
    """
    res = FolderResult(name)
    floor = archive.folder_floor(folder_id)
    saved_uv, _ = archive.folder_sync_state(folder_id)
    if floor is None:
        return res
    sel = await client.select(archive.folder_info(folder_id)["remote_name"],
                              encoded=True)
    if sel.uidvalidity != saved_uv:
        log.warning("%r: UIDVALIDITY changed; older mail waits for a full sync", name)
        res.skipped = True
        return res
    local = archive.local_messages(folder_id)
    # Below the newest local UID anything missing is ours to fetch: older mail
    # under the floor, and gaps an interrupted earlier run left above it.
    top = max(local, default=floor)
    older = sorted((u for u in await _list_uids(client, sel, 1, top - 1)
                    if u not in local), reverse=True)
    todo = older if count is None else older[:count]
    # Lowered before downloading, to the lowest UID wanted and never above
    # the old floor: local mail must stay at or above it. It is cleared only
    # after the last message arrived, so an interrupted run still shows that
    # older mail is missing and the next call fills the hole.
    new_floor = min(todo[-1], floor) if todo else floor
    if new_floor != floor:
        archive.set_folder_floor(folder_id, new_floor)
    track_modseq = sel.highestmodseq is not None and not sel.nomodseq
    res.added = await _download(archive, folder_id, client, todo, batch,
                                track_modseq)
    if len(todo) == len(older):         # nothing older left on the server
        new_floor = None
        archive.set_folder_floor(folder_id, None)
    log.info("%r: older mail, %s requested, %d downloaded, fetch floor %s -> %s",
             name, "all" if count is None else count, res.added, floor, new_floor)
    return res


async def _download(archive, folder_id, client, uids, batch, track_modseq) -> int:
    """Fetch *uids* in that order (callers pass newest first), committing each
    batch, so the list fills from the top while the rest downloads."""
    fetch_items = "UID FLAGS BODY.PEEK[]" + (" MODSEQ" if track_modseq else "")
    added = 0
    for i in range(0, len(uids), batch):
        chunk = uids[i:i + batch]
        t0 = time.monotonic()
        got = await client.uid_fetch(",".join(map(str, chunk)), fetch_items)
        log.debug("fetched %d message(s) in %.2f s", len(got), time.monotonic() - t0)
        with archive.transaction():
            for uid in chunk:
                d = got.get(uid)
                if d is None or not isinstance(d.get("BODY[]"), bytes):
                    continue            # vanished between list and fetch
                archive.add_message(folder_id, d["BODY[]"], uid=uid,
                                    flags=_flags(d.get("FLAGS")),
                                    modseq=_modseq(d))
                added += 1
    return added


def _apply_flags(archive, folder_id, uid, d, local) -> int:
    new = _flags(d.get("FLAGS"))
    old, old_ms = local[uid]
    ms = _modseq(d)
    if new == old and (ms is None or ms == old_ms):
        return 0
    log.debug("UID %d flags %r -> %r", uid, old, new)
    archive.update_message_flags(folder_id, uid, new, ms if ms is not None else old_ms)
    local[uid] = (new, ms if ms is not None else old_ms)
    return int(new != old)
