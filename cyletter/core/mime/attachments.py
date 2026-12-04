# SPDX-License-Identifier: GPL-3.0-or-later
"""Saving and opening attachments without trusting their names."""

import os
import re
import shutil
import tempfile

RISKY_EXTENSIONS = frozenset({
    "exe", "com", "bat", "cmd", "scr", "pif", "msi", "msp", "dll", "jar", "js",
    "jse", "vbs", "vbe", "wsf", "wsh", "ps1", "psm1", "lnk", "hta", "cpl",
    "reg", "sh", "bash", "csh", "run", "bin", "appimage", "desktop", "py",
    "pl", "rb", "php", "deb", "rpm", "apk", "iso", "dmg", "app", "command",
    "docm", "xlsm", "pptm", "svg", "html", "htm", "xhtml",
})
_BAD = re.compile(r'[\x00-\x1f\x7f/\\:*?"<>|]')


def safe_name(name: str, fallback="attachment") -> str:
    """A bare, printable file name: no path, no control chars, no leading dots."""
    name = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = _BAD.sub("_", name).strip(" .")
    return name[:150] or fallback


def is_risky(name: str) -> bool:
    """True when the file would run or script something when opened.

    Looks at every dot-separated part after the first, so ``a.pdf.exe`` and
    ``photo.jpg.js`` are caught as well as ``setup.exe``.
    """
    parts = safe_name(name).lower().split(".")[1:]
    return any(p in RISKY_EXTENSIONS for p in parts)


def save_to(attachment, path) -> str:
    """Write *attachment* to *path* (private, never follows a symlink)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(attachment.data)
    return str(path)


class TempFiles:
    """Private scratch directory for 'open' actions; removed by cleanup()."""

    def __init__(self):
        self._dir = None

    def write(self, attachment) -> str:
        if self._dir is None:
            self._dir = tempfile.mkdtemp(prefix="cyletter-")      # mode 0700
        n = len(os.listdir(self._dir))
        sub = os.path.join(self._dir, str(n))
        os.mkdir(sub, 0o700)
        return save_to(attachment, os.path.join(sub, safe_name(attachment.name)))

    def cleanup(self):
        if self._dir is not None:
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir = None
