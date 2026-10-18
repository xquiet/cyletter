# SPDX-License-Identifier: GPL-3.0-or-later
"""Mirror IMAP folders into an Archive.

Download only: server state wins. Each folder is synced with QRESYNC when the
server offers it and we hold a saved (UIDVALIDITY, HIGHESTMODSEQ), with
CONDSTORE CHANGEDSINCE otherwise, and with a full flag comparison as the last
resort. Folder state is saved only after the folder finished, so an
interrupted run is repeated from the old state; every step is idempotent.

A UIDVALIDITY change discards the cached copies of that folder and downloads
it again (the server is the source of truth for mirrored folders).
"""

from dataclasses import dataclass

from .push import push_ops

SPECIAL_USE = {
    "\\sent": "sent", "\\drafts": "drafts", "\\trash": "trash",
    "\\junk": "junk", "\\archive": "archive", "\\all": "all",
    "\\flagged": "flagged",
}
BATCH = 20


@dataclass
class FolderResult:
    name: str
    added: int = 0
    removed: int = 0
    flags_changed: int = 0
    reset: bool = False
    skipped: bool = False


def _flags(value) -> str:
    return " ".join(sorted(str(f) for f in (value or [])))


def _modseq(d):
    v = d.get("MODSEQ")
    return int(v[0]) if isinstance(v, list) and v else None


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
        return fid
    parts = info.name.split(info.delimiter) if info.delimiter else [info.name]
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
    """``{folder name: FolderResult}`` plus ``.push`` (the PushResult)."""
    push = None


async def sync_account(archive, account_id, client, *, batch=BATCH, only=None,
                       push=True):
    """Push queued changes, then pull every selectable folder."""
    results = SyncReport()
    if push:
        results.push = await push_ops(archive, account_id, client)
        from espedy.core.smtp import append_sent_copies
        results.push.sent_copies = await append_sent_copies(
            archive, account_id, client)
    for info in await client.list_folders():
        if any(a.lower() in ("\\noselect", "\\nonexistent")
               for a in info.attributes):
            continue
        if only is not None and info.name not in only:
            continue
        fid = _ensure_folder(archive, account_id, info)
        results[info.name] = await sync_folder(
            archive, fid, client, info.name, batch=batch)
    return results


async def sync_folder(archive, folder_id, client, name, *, batch=BATCH):
    res = FolderResult(name)
    saved_uv, saved_ms = archive.folder_sync_state(folder_id)
    local = archive.local_messages(folder_id)
    caps = client.capabilities
    use_qresync = ("QRESYNC" in caps and saved_uv is not None
                   and saved_ms is not None and local is not None)
    if "CONDSTORE" in caps:
        wanted = ["CONDSTORE"] + (["QRESYNC"] if "QRESYNC" in caps else [])
        await client.enable(*wanted)

    if use_qresync and "QRESYNC" in client.enabled:
        sel = await client.select(name, qresync=(saved_uv, saved_ms))
    else:
        use_qresync = False
        sel = await client.select(name)

    if saved_uv is not None and sel.uidvalidity != saved_uv:
        archive.clear_folder(folder_id)
        archive.set_folder_sync_state(folder_id, sel.uidvalidity, None)
        local, saved_ms, use_qresync = {}, None, False
        res.reset = True
        if sel.changed or sel.vanished:     # resync data refers to old state
            sel = await client.select(name)

    track_modseq = sel.highestmodseq is not None and not sel.nomodseq
    new_uids: set[int] = set()

    if use_qresync:
        gone = [u for u in sel.vanished if u in local]
        archive.delete_by_uids(folder_id, gone)
        res.removed += len(gone)
        for d in sel.changed:
            uid = int(d["UID"])
            if uid in local:
                res.flags_changed += _apply_flags(archive, folder_id, uid, d, local)
            else:
                new_uids.add(uid)
    elif sel.exists and not local:
        # Nothing cached yet (first sync or after a reset): one listing is
        # enough, flags arrive together with each message body.
        new_uids = set(await client.uid_search("ALL"))
    elif sel.exists:
        server_uids = set(await client.uid_search("ALL"))
        gone = [u for u in local if u not in server_uids]
        archive.delete_by_uids(folder_id, gone)
        res.removed += len(gone)
        for u in gone:
            del local[u]
        items = "FLAGS MODSEQ" if track_modseq else "FLAGS"
        since = saved_ms if (track_modseq and saved_ms is not None
                             and not res.reset) else None
        flags_now = await client.uid_fetch("1:*", items, changed_since=since)
        for uid, d in flags_now.items():
            if uid in local:
                res.flags_changed += _apply_flags(archive, folder_id, uid, d, local)
        new_uids |= server_uids - set(local)
    else:
        archive.delete_by_uids(folder_id, list(local))
        res.removed += len(local)
        local = {}

    # Anything above our highest known UID is new, whatever the path found.
    top = max(local, default=0)
    if sel.exists and (local or use_qresync):
        tail = await client.uid_fetch("%d:*" % (top + 1), "UID")
        new_uids |= {u for u in tail if u > top}
    new_uids -= set(local)

    fetch_items = "UID FLAGS BODY.PEEK[]" + (" MODSEQ" if track_modseq else "")
    todo = sorted(new_uids)
    for i in range(0, len(todo), batch):
        chunk = todo[i:i + batch]
        got = await client.uid_fetch(",".join(map(str, chunk)), fetch_items)
        with archive.transaction():
            for uid in chunk:
                d = got.get(uid)
                if d is None or not isinstance(d.get("BODY[]"), bytes):
                    continue            # vanished between list and fetch
                archive.add_message(folder_id, d["BODY[]"], uid=uid,
                                    flags=_flags(d.get("FLAGS")),
                                    modseq=_modseq(d))
                res.added += 1

    archive.set_folder_sync_state(
        folder_id, sel.uidvalidity,
        sel.highestmodseq if track_modseq else None)
    return res


def _apply_flags(archive, folder_id, uid, d, local) -> int:
    new = _flags(d.get("FLAGS"))
    old, old_ms = local[uid]
    ms = _modseq(d)
    if new == old and (ms is None or ms == old_ms):
        return 0
    archive.update_message_flags(folder_id, uid, new, ms if ms is not None else old_ms)
    local[uid] = (new, ms if ms is not None else old_ms)
    return int(new != old)
