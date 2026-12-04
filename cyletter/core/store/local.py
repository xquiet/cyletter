# SPDX-License-Identifier: GPL-3.0-or-later
"""Local archives: named folder trees that live only in the archive file.

A local archive is an ``account`` row of kind ``local`` in the profile
archive, built with the same calls as the mirror of an IMAP account
(``add_account``, ``add_folder``, ``add_message``); it has no server side, so
nothing in it is ever queued or synced. `export` writes one of them to a
separate archive file of the identical format, which is always encrypted
under its own passphrase: there is no plain-text export.
"""

import logging
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from .archive import Archive, ArchiveError, ArchiveExists, WrongPassphrase

log = logging.getLogger(__name__)

NAME_MAX = 64
NAME_PUNCT = " -_."
PATH_DEPTH_MAX = 16
MIN_PASSPHRASE = 12             # characters
MIN_DISTINCT = 5                # different characters
FLAGS_MAX = 32                  # flags kept per imported message
_FLAG = re.compile(r"\\?[A-Za-z0-9$_.-]{1,64}\Z")


class LocalArchiveError(ArchiveError):
    pass


class WeakPassphrase(LocalArchiveError):
    pass


class NameTaken(LocalArchiveError):
    pass


@dataclass
class ExportResult:
    path: Path                  # export: the file; import: the archive name
    folders: int
    messages: int


def check_name(name, what="name") -> str:
    """Return *name* (NFC) if it is a simple name, else raise.

    Simple: 1 to 64 letters, digits, spaces and ``- _ .``; it starts with a
    letter or digit and does not end with a space or dot. That leaves out path
    separators, control and bidi characters and everything a shell, a menu or
    a file name could trip over.
    """
    if not isinstance(name, str):
        raise LocalArchiveError("%s must be text" % what)
    name = unicodedata.normalize("NFC", name)
    if not name:
        raise LocalArchiveError("%s is empty" % what)
    if len(name) > NAME_MAX:
        raise LocalArchiveError("%s is longer than %d characters" % (what, NAME_MAX))
    if not all(ch.isalnum() or ch in NAME_PUNCT for ch in name):
        raise LocalArchiveError(
            "%s may only hold letters, digits, spaces and - _ ." % what)
    if not name[0].isalnum():
        raise LocalArchiveError("%s must start with a letter or a digit" % what)
    if name[-1] in " .":
        raise LocalArchiveError("%s must not end with a space or a dot" % what)
    return name


def check_passphrase(passphrase, name="") -> str:
    """Refuse a passphrase too weak to protect an exported archive."""
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
        raise WeakPassphrase(
            "the passphrase needs at least %d characters" % MIN_PASSPHRASE)
    if len(set(passphrase)) < MIN_DISTINCT:
        raise WeakPassphrase(
            "the passphrase needs at least %d different characters" % MIN_DISTINCT)
    if name and passphrase.casefold() == name.casefold():
        raise WeakPassphrase("the passphrase must not be the archive name")
    return passphrase


def local_archives(archive):
    """Return ``[(account_id, name)]`` of the local archives, oldest first."""
    return [(aid, name) for aid, name, kind in archive.accounts() if kind == "local"]


def find(archive, name) -> int:
    for aid, known in local_archives(archive):
        if known == name:
            return aid
    raise LocalArchiveError("no such local archive: %s" % name)


def create(archive, name) -> int:
    """Add an empty local archive; names are unique among all accounts."""
    name = check_name(name, "archive name")
    for _aid, known, _kind in archive.accounts():
        if known.casefold() == name.casefold():
            raise NameTaken("the name is already in use: %s" % known)
    aid = archive.add_account(name, "local")
    log.info("local archive %d created", aid)
    return aid


def _require_local(archive, account_id):
    for aid, name, kind in archive.accounts():
        if aid == account_id:
            if kind != "local":
                raise LocalArchiveError("%s is not a local archive" % name)
            return name
    raise LocalArchiveError("no such local archive: %s" % account_id)


def _child(archive, account_id, parent_id, name):
    """Id of the folder called *name* (any letter case) under *parent_id*."""
    for fid, parent, known, _su in archive.folders(account_id):
        if parent == parent_id and known.casefold() == name.casefold():
            return fid
    return None


def add_folder(archive, account_id, name, parent_id=None) -> int:
    """Add one folder to a local archive, below *parent_id* if given."""
    _require_local(archive, account_id)
    name = check_name(name, "folder name")
    if parent_id is not None:
        info = archive.folder_info(parent_id)
        if info is None or info["account_id"] != account_id:
            raise LocalArchiveError("the parent folder is not in this archive")
    if _child(archive, account_id, parent_id, name) is not None:
        raise LocalArchiveError("the folder already exists: %s" % name)
    return archive.add_folder(account_id, name, parent_id=parent_id)


def _local_folder(archive, folder_id):
    info = archive.folder_info(folder_id)
    if info is None:
        raise LocalArchiveError("no such folder: %s" % folder_id)
    if info["kind"] != "local":
        raise LocalArchiveError("%s is not a folder of a local archive"
                                % info["name"])
    return info


def find_folder(archive, account_id, path) -> int:
    """Id of the folder ``A/B/C`` of a local archive."""
    _require_local(archive, account_id)
    for fid, known, _su, _count in archive.folder_paths(account_id):
        if known == path:
            return fid
    raise LocalArchiveError("no such folder: %s" % path)


def contents(archive, account_id=None, folder_id=None):
    """``(folders, messages)`` a delete of the archive or folder would remove."""
    if folder_id is not None:
        _local_folder(archive, folder_id)
        ids = archive.folder_subtree(folder_id)
    else:
        _require_local(archive, account_id)
        ids = [f[0] for f in archive.folders(account_id)]
    return len(ids), archive.count_messages(ids)


def rename(archive, account_id, name) -> str:
    """Give a local archive another name; returns it."""
    _require_local(archive, account_id)
    name = check_name(name, "archive name")
    for aid, known, _kind in archive.accounts():
        if aid != account_id and known.casefold() == name.casefold():
            raise NameTaken("the name is already in use: %s" % known)
    archive.rename_account(account_id, name)
    log.info("local archive %d renamed", account_id)
    return name


def delete(archive, account_id):
    """Remove a local archive for good; returns ``(folders, messages)`` removed."""
    removed = contents(archive, account_id=account_id)
    archive.delete_account(account_id)
    log.info("local archive %d deleted: %d folder(s), %d message(s)",
             account_id, *removed)
    return removed


def rename_folder(archive, folder_id, name) -> str:
    info = _local_folder(archive, folder_id)
    name = check_name(name, "folder name")
    parent = [f[1] for f in archive.folders(info["account_id"])
              if f[0] == folder_id][0]
    other = _child(archive, info["account_id"], parent, name)
    if other is not None and other != folder_id:
        raise LocalArchiveError("the folder already exists: %s" % name)
    archive.rename_folder(folder_id, name)
    return name


def delete_folder(archive, folder_id):
    """Remove a folder of a local archive with everything below it; returns
    ``(folders, messages)`` removed."""
    removed = contents(archive, folder_id=folder_id)
    archive.delete_folder(folder_id)
    log.info("local folder %d deleted: %d folder(s), %d message(s)",
             folder_id, *removed)
    return removed


def add_path(archive, account_id, path) -> int:
    """Add the folder ``A/B/C``, with the parents it still lacks."""
    _require_local(archive, account_id)
    parts = [check_name(p, "folder name") for p in str(path).split("/")]
    if len(parts) > PATH_DEPTH_MAX:
        raise LocalArchiveError("folders nest at most %d deep" % PATH_DEPTH_MAX)
    with archive.transaction():
        parent = None
        for part in parts[:-1]:
            found = _child(archive, account_id, parent, part)
            parent = found if found is not None else \
                archive.add_folder(account_id, part, parent_id=parent)
        return add_folder(archive, account_id, parts[-1], parent)


def clean_flags(flags) -> str:
    """Flags read from a foreign archive file, reduced to well-formed ones."""
    return " ".join([f for f in str(flags or "").split() if _FLAG.match(f)][:FLAGS_MAX])


def _copy_tree(src, src_account, dst, dst_account):
    """Copy the folders and mail of one account into another, empty one.

    Everything read from *src* is checked like user input (it may be a file
    from somebody else): folder names, nesting, duplicates, flags. Returns
    ``(folders, messages)``.
    """
    folders = messages = 0
    mapped, depth = {None: None}, {None: 0}
    todo = list(src.folders(src_account))
    while todo:                                 # parents before their children
        ready = [f for f in todo if f[1] in mapped]
        if not ready:
            raise LocalArchiveError("the folder tree is broken")
        for fid, parent, fname, _special in ready:
            depth[fid] = depth[parent] + 1
            if depth[fid] > PATH_DEPTH_MAX:
                raise LocalArchiveError(
                    "folders nest at most %d deep" % PATH_DEPTH_MAX)
            mapped[fid] = add_folder(dst, dst_account, fname, mapped[parent])
            folders += 1
            for row in src.list_messages(fid):
                dst.add_message(mapped[fid], src.raw_message(row[0]),
                                flags=clean_flags(row[5]))
                messages += 1
        todo = [f for f in todo if f[0] not in mapped]
    return folders, messages


def export(archive, account_id, dest, passphrase) -> ExportResult:
    """Write a local archive, folders and mail, to the new file *dest*.

    *dest* is an archive like the profile one, encrypted under *passphrase*
    (checked by `check_passphrase`); an existing file is never replaced and a
    failed export leaves no file behind.
    """
    name = _require_local(archive, account_id)
    check_passphrase(passphrase, name)
    dest = Path(dest)
    try:
        out = Archive.create(dest, passphrase, name=name, role="user")
    except ArchiveExists:
        raise LocalArchiveError("the file already exists: %s" % dest) from None
    try:
        with out.transaction():
            folders, messages = _copy_tree(
                archive, account_id, out, out.add_account(name, "local"))
        out.make_portable()
    except BaseException:
        out.close()
        for suffix in ("", "-wal", "-shm"):
            Path(str(dest) + suffix).unlink(missing_ok=True)
        raise
    out.close()
    log.info("local archive %d exported to %s: %d folder(s), %d message(s)",
             account_id, dest, folders, messages)
    return ExportResult(dest, folders, messages)


def import_file(archive, source, passphrase, name=None) -> list:
    """Add the local archives of the archive file *source* to *archive*.

    *source* is a file written by `export` (or any cyletter archive: only its
    local archives are taken) and *passphrase* is its own. *name* renames the
    archive on the way in, when the file holds exactly one. The file keeps
    its content (one of an older format is upgraded in place, as on any
    open); a failed import adds nothing. Returns one `ExportResult` per
    archive added, its ``path`` being the name it got.
    """
    source = Path(source)
    if not source.is_file():
        raise LocalArchiveError("no such file: %s" % source)
    if source.resolve() == Path(archive.path).resolve():
        raise LocalArchiveError("that is the open profile archive")
    try:
        src = Archive.open(source, passphrase)
    except WrongPassphrase:
        raise WrongPassphrase(
            "wrong passphrase, or not an cyletter archive: %s" % source) from None
    done = []
    with src:
        found = local_archives(src)
        if not found:
            raise LocalArchiveError("the file holds no local archive")
        if name is not None and len(found) != 1:
            raise LocalArchiveError(
                "the file holds %d local archives: they keep their names"
                % len(found))
        with archive.transaction():
            for src_account, src_name in found:
                target = create(archive, src_name if name is None else name)
                folders, messages = _copy_tree(src, src_account, archive, target)
                done.append(ExportResult(
                    check_name(src_name if name is None else name),
                    folders, messages))
    log.info("%d local archive(s) imported from %s: %d message(s)",
             len(done), source, sum(d.messages for d in done))
    return done


def open_readonly(source, passphrase) -> Archive:
    """Open an archive file to look at it: nothing in it can change."""
    source = Path(source)
    if not source.is_file():
        raise LocalArchiveError("no such file: %s" % source)
    try:
        return Archive.open(source, passphrase, readonly=True)
    except WrongPassphrase:
        raise WrongPassphrase(
            "wrong passphrase, or not an cyletter archive: %s" % source) from None
