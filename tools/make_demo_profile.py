#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Create a throwaway cyletter profile with sample mail, for screenshots and manual tests.

    CYLETTER_HOME=/tmp/cyletter-demo CYLETTER_PASSPHRASE=demo python3 tools/make_demo_profile.py
    CYLETTER_HOME=/tmp/cyletter-demo CYLETTER_PASSPHRASE=demo python3 -m cyletter gui
"""

import base64
import os
import sys
import zlib
import struct
from email.message import EmailMessage
from email.utils import format_datetime
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cyletter.app.config import AccountConfig, Paths, save_accounts  # noqa: E402
from cyletter.core.store import Archive  # noqa: E402


def png(w, h, pixel):
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff))
    rows = b"".join(b"\x00" + b"".join(bytes(pixel(x, y)) for x in range(w))
                    for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def badge(x, y):
    d = ((x - 31.5) ** 2 + (y - 31.5) ** 2) ** 0.5
    return (32, 96, 192) if d < 22 else (255, 255, 255) if d < 26 else (238, 242, 250)


NOW = datetime(2026, 10, 18, 9, 30, tzinfo=timezone.utc)


def mail(n, sender, subject, text, html=None, attach=None, cid=None, hours=0):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, "Matteo <matteo@example.org>", subject
    m["Date"] = format_datetime(NOW - timedelta(hours=hours))
    m["Message-ID"] = "<demo%d@example.org>" % n
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
        if cid:
            m.get_payload()[1].add_related(cid, "image", "png", cid="<logo@example.org>")
    for name, data, mt, st in attach or []:
        m.add_attachment(data, maintype=mt, subtype=st, filename=name)
    return m.as_bytes()


NEWS = """<html><body style="font-family:sans-serif">
<table width="100%" cellpadding="12" style="background:#eef2fa"><tr><td>
<img src="cid:logo@example.org" width="64" height="64" style="vertical-align:middle">
<span style="font-size:22px;color:#2060c0"><b>ManaTools Monthly</b></span></td></tr></table>
<h2>October release notes</h2>
<p>A new <b>HTML view</b> renders mail safely: no scripts, no tracking pixels.</p>
<ul><li>Remote content stays blocked until you ask</li>
<li>Links show their real target before opening</li></ul>
<p><a href="https://example.org/release">Read the full announcement</a></p>
<img src="https://tracker.example/pixel.gif" width="1" height="1">
</body></html>"""


def main():
    paths = Paths.default()
    paths.archive.parent.mkdir(parents=True, exist_ok=True)
    if paths.archive.exists():
        sys.exit("refusing to overwrite %s" % paths.archive)
    pw = os.environ.get("CYLETTER_PASSPHRASE", "demo")
    with Archive.create(paths.archive, pw, name="demo") as a:
        acc = a.add_account("home", "imap")
        inbox = a.add_folder(acc, "INBOX", special_use="inbox", remote_name="INBOX")
        sent = a.add_folder(acc, "Sent", special_use="sent", remote_name="Sent")
        work = a.add_folder(acc, "Work")
        proj = a.add_folder(acc, "Projects", parent_id=work, remote_name="Work/Projects")
        a.add_folder(acc, "Trash", special_use="trash", remote_name="Trash")
        pdf = (b"%PDF-1.4\n" + b"x" * 24000)
        rows = [
            (inbox, "Ada Lovelace <ada@example.org>", "Analytical engine: draft attached",
             "Hi Matteo,\n\nthe draft of the notes is attached. Please check section 3\n"
             "and tell me if the diagrams are clear enough.\n\nAda\n", None, None,
             [("notes.pdf", pdf, "application", "pdf"), ("diagram.png", png(64, 64, badge), "image", "png")], 1, "\\Seen"),
            (inbox, "ManaTools <news@manatools.example>", "ManaTools Monthly: October",
             "ManaTools Monthly\nHTML view renders mail safely.", NEWS, png(64, 64, badge), None, 3, ""),
            (inbox, "Grace Hopper <grace@example.org>", "Re: compiler schedule",
             "On Friday we ship the first release candidate.\nCan you review the changelog before then?\n",
             None, None, None, 7, "\\Seen \\Flagged"),
            (inbox, "Linus <linus@example.org>", "Merge window opens", "Two weeks, then we freeze.\n",
             None, None, None, 26, "\\Seen"),
            (inbox, "Katherine J. <kj@example.org>", "Orbit calculations", "Numbers look right now.\n",
             None, None, None, 50, ""),
            (sent, "Matteo <matteo@example.org>", "Re: compiler schedule", "Will do, thanks.\n",
             None, None, None, 6, "\\Seen"),
            (proj, "Alan T. <alan@example.org>", "Halting problem, revisited", "Short note on the proof.\n",
             None, None, None, 80, "\\Seen"),
        ]
        for n, (fid, sender, subj, text, html, cid, att, hrs, flags) in enumerate(rows, 1):
            a.add_message(fid, mail(n, sender, subj, text, html, att, cid, hrs), uid=n, flags=flags)
    save_accounts(paths.config_file, [AccountConfig(
        "home", "imap.example.org", "matteo", email="matteo@example.org",
        display_name="Matteo", smtp_host="smtp.example.org")])
    print("demo profile in", paths.archive.parent)


main()
