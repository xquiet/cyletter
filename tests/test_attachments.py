# SPDX-License-Identifier: GPL-3.0-or-later
import os
import stat
from email.message import EmailMessage

import pytest

from cyletter.core.mime import TempFiles, is_risky, render_message, safe_name, save_to
from cyletter.core.mime.render import Attachment


@pytest.mark.parametrize("name,expected", [
    ("report.pdf", "report.pdf"),
    ("../../etc/passwd", "passwd"),
    ("C:\\Users\\x\\evil.exe", "evil.exe"),
    ("..", "attachment"),
    ("", "attachment"),
    ("a\x00b\nc.txt", "a_b_c.txt"),
    (".bashrc", "bashrc"),
    ("x" * 400 + ".txt", "x" * 150),
])
def test_safe_name(name, expected):
    assert safe_name(name) == expected


@pytest.mark.parametrize("name,risky", [
    ("setup.exe", True), ("photo.jpg.js", True), ("doc.pdf.exe", True),
    ("run.SH", True), ("macro.docm", True), ("page.html", True),
    ("holiday.jpg", False), ("report.pdf", False), ("archive.tar.gz", False),
    ("noext", False),
])
def test_is_risky(name, risky):
    assert is_risky(name) is risky


def test_render_keeps_attachment_bytes():
    m = EmailMessage()
    m.set_content("hi")
    m.add_attachment(b"PAYLOAD", maintype="application", subtype="pdf", filename="a.pdf")
    (att,) = render_message(m.as_bytes()).attachments
    assert (att.name, att.size, att.data) == ("a.pdf", 7, b"PAYLOAD")
    assert "PAYLOAD" not in repr(att)


def test_save_is_private_and_refuses_symlink(tmp_path):
    att = Attachment("a.txt", "text/plain", 3, b"abc")
    target = tmp_path / "out.txt"
    save_to(att, target)
    assert target.read_bytes() == b"abc"
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600
    link = tmp_path / "link.txt"
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    link.symlink_to(victim)
    with pytest.raises(OSError):
        save_to(att, link)
    assert victim.read_text() == "keep"


def test_tempfiles_private_unique_and_cleaned():
    t = TempFiles()
    a = t.write(Attachment("../x.txt", "text/plain", 1, b"1"))
    b = t.write(Attachment("x.txt", "text/plain", 1, b"2"))
    assert a != b and os.path.basename(a) == "x.txt"
    assert stat.S_IMODE(os.stat(os.path.dirname(a)).st_mode) == 0o700
    d = os.path.dirname(os.path.dirname(a))
    t.cleanup()
    assert not os.path.exists(d)
