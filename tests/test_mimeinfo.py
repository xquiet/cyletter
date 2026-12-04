# SPDX-License-Identifier: GPL-3.0-or-later
"""The fast list-view parser must agree with the slow reference on real shapes."""

import base64
import quopri
import time
from email.message import EmailMessage

import pytest

from cyletter.core.store.mimeinfo import parse_info
from tests._mimeinfo_reference import parse_info as reference


def norm(info):
    return (info.subject.strip(), info.sender, info.recipients, info.msgid, info.in_reply_to,
            info.date, info.preview, " ".join(info.body_text.split()),
            info.has_attach, info.size, info.rfc822_hash)


def build(**kw):
    m = EmailMessage()
    m["From"] = kw.get("sender", "Ada Lovelace <ada@x.org>")
    m["To"] = "bob@x.org, Cy <cy@x.org>"
    if kw.get("cc"):
        m["Cc"] = kw["cc"]
    m["Subject"] = kw.get("subject", "Plain subject")
    m["Date"] = "Sat, 17 Oct 2026 10:00:00 +0000"
    m["Message-ID"] = "<id1@x.org>"
    m["In-Reply-To"] = "<id0@x.org>"
    m.set_content(kw.get("body", "hello world\nsecond line\n"))
    if kw.get("html"):
        m.add_alternative(kw["html"], subtype="html")
    for name, data in kw.get("attachments", []):
        m.add_attachment(data, maintype="application", subtype="octet-stream",
                         filename=name)
    return m.as_bytes()


CASES = {
    "plain": build(),
    "unicode subject": build(subject="Grüße aus München — ✓"),
    "unicode sender": build(sender='"Zoë Müller" <zoe@x.org>'),
    "cc": build(cc="dee@x.org"),
    "alternative": build(html="<p>Hello <b>rich</b> world</p>"),
    "attachment": build(attachments=[("a.pdf", b"%PDF" * 100)]),
    "non-ascii body": build(body="perché città — ok\n"),
    "long subject": build(subject="word " * 60),
}


@pytest.mark.parametrize("name", list(CASES))
def test_matches_reference(name):
    assert norm(parse_info(CASES[name])) == norm(reference(CASES[name]))


def test_encodings_and_oddities():
    qp = (b"From: a@x.org\r\nSubject: =?utf-8?q?Caff=C3=A8_latte?=\r\n"
          b"Content-Type: text/plain; charset=utf-8\r\n"
          b"Content-Transfer-Encoding: quoted-printable\r\n\r\n" + quopri.encodestring("città".encode()))
    b64 = (b"From: a@x.org\r\nSubject: =?utf-8?b?" + base64.b64encode("Né".encode()) + b"?=\r\n"
           b"Content-Type: text/plain; charset=iso-8859-1\r\n"
           b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode("caffè".encode("latin-1")))
    for raw in (qp, b64):
        assert norm(parse_info(raw)) == norm(reference(raw))
    assert parse_info(qp).subject == "Caffè latte" and "città" in parse_info(qp).body_text


def test_garbage_never_raises():
    for raw in (b"", b"\xff\xfe\x00junk", b"Content-Type: text/plain; charset=bogus\r\n\r\nx \xe9",
                b"Subject: " + b"A" * 100000, b"Date: not a date\r\n\r\nbody"):
        info = parse_info(raw)
        assert info.size == len(raw)


def test_body_text_is_capped():
    raw = b"Subject: big\r\n\r\n" + b"word " * 2_000_000
    assert len(parse_info(raw).body_text) <= 1_000_000


def test_much_faster_than_reference():
    raw = CASES["alternative"]
    n = 300
    t = time.perf_counter()
    for _ in range(n):
        parse_info(raw)
    fast = time.perf_counter() - t
    t = time.perf_counter()
    for _ in range(n):
        reference(raw)
    slow = time.perf_counter() - t
    assert fast * 2 < slow, (fast, slow)
