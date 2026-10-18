# SPDX-License-Identifier: GPL-3.0-or-later
from email import policy
from email.parser import BytesParser

import pytest

from espedy.core.mime import (ComposeError, Draft, build_message, make_forward,
                              make_reply, render_message)


def parse(raw):
    return BytesParser(policy=policy.default).parsebytes(raw)


def test_build_plain_with_attachment_and_bcc():
    raw, env_from, rcpts = build_message(Draft(
        from_addr="Ada <ada@x.org>", to=["bob@x.org"], cc=["Cy <cy@x.org>"],
        bcc=["secret@x.org"], subject="Grüße", body="Hello wörld\n",
        attachments=[("../../etc/passwd", b"data", "text/plain")]))
    assert env_from == "ada@x.org"
    assert rcpts == ["bob@x.org", "cy@x.org", "secret@x.org"]
    m = parse(raw)
    assert m["Bcc"] is None and b"secret@x.org" not in raw
    assert m["Subject"] == "Grüße" and m["Message-ID"].endswith("@x.org>")
    assert raw.isascii()                                  # 7-bit safe on the wire
    assert [p.get_filename() for p in m.iter_attachments()] == ["passwd"]
    assert render_message(raw).text.startswith("Hello wörld")


def test_html_alternative():
    raw, _, _ = build_message(Draft(from_addr="a@x.org", to=["b@x.org"],
                                    body="plain", html="<p>rich</p>"))
    r = render_message(raw)
    assert r.has_html and "rich" in r.html and r.text.startswith("plain")


@pytest.mark.parametrize("field,value", [
    ("subject", "Hi\r\nBcc: evil@x.org"),
    ("subject", "Hi\nX-Injected: 1"),
    ("to", ["bob@x.org\r\nBcc: evil@x.org"]),
    ("from_addr", "a@x.org\r\nX: y"),
    ("in_reply_to", "<1@x>\r\nBcc: e@x"),
])
def test_header_injection_rejected(field, value):
    d = Draft(from_addr="a@x.org", to=["b@x.org"], subject="s")
    setattr(d, field, value)
    with pytest.raises(ComposeError):
        build_message(d)


@pytest.mark.parametrize("to", [[], ["not-an-address"], ["a@b@c"], ["<>"]])
def test_bad_recipients(to):
    with pytest.raises(ComposeError):
        build_message(Draft(from_addr="a@x.org", to=to))


def test_reply_and_reply_all():
    orig = render_message(
        b"From: Bob <bob@x.org>\r\nTo: me@x.org, Cy <cy@x.org>\r\nCc: dee@x.org\r\n"
        b"Subject: Plans\r\nDate: Sat, 17 Oct 2026 10:00:00 +0000\r\n"
        b"Message-ID: <m1@x.org>\r\nReferences: <m0@x.org>\r\n\r\nline1\r\n\r\nline2\r\n")
    d = make_reply(orig, "Me <me@x.org>")
    assert d.to == ["Bob <bob@x.org>"] and d.cc == []
    assert d.subject == "Re: Plans" and d.in_reply_to == "<m1@x.org>"
    assert d.references == "<m0@x.org> <m1@x.org>"
    assert "> line1" in d.body and "\n>\n" in d.body
    da = make_reply(orig, "Me <me@x.org>", reply_all=True)
    assert [a.split("<")[-1].strip(">") for a in da.cc] == ["cy@x.org", "dee@x.org"]
    again = make_reply(render_message(b"Subject: Re: Plans\r\nFrom: b@x.org\r\n\r\nx"),
                       "me@x.org")
    assert again.subject == "Re: Plans"                  # no "Re: Re:"
    raw, _, rcpts = build_message(da)
    assert rcpts == ["bob@x.org", "cy@x.org", "dee@x.org"]
    assert parse(raw)["In-Reply-To"] == "<m1@x.org>"


def test_forward():
    orig = render_message(b"From: b@x.org\r\nTo: me@x.org\r\nSubject: Plans\r\n"
                          b"Date: d\r\n\r\nbody\r\n")
    d = make_forward(orig, "me@x.org")
    assert d.subject == "Fwd: Plans" and d.to == []
    assert "Forwarded message" in d.body and "body" in d.body


def test_very_long_lines_stay_wire_safe():
    raw, _, _ = build_message(Draft(from_addr="a@x.org", to=["b@x.org"],
                                    body="x" * 5000 + "\n"))
    assert raw.isascii() and max(len(l) for l in raw.split(b"\r\n")) <= 998
    assert render_message(raw).text.strip() == "x" * 5000
