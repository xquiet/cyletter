# SPDX-License-Identifier: GPL-3.0-or-later
from email import policy
from email.parser import BytesParser

import pytest

from cyletter.core.mime import (ComposeError, Draft, build_draft, build_message, make_edit,
                              make_forward,
                              make_reply, render_message)
from cyletter.core.mime import list_address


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


def test_edit_restores_a_stored_draft():
    stored = Draft(from_addr="Old <old@x.org>", to=["Bob <b@x.org>", "c@x.org"],
                   cc=["d@x.org"], bcc=["e@x.org"], subject="Pl\u00e4ne",
                   body="half written\n", in_reply_to="<m1@x.org>",
                   references="<m0@x.org> <m1@x.org>",
                   attachments=[("a.txt", b"data", "text/plain")])
    msg = parse(build_message(stored)[0])
    msg["Bcc"] = "e@x.org"              # a draft on the server keeps its Bcc
    d = make_edit(render_message(msg.as_bytes()), "me@x.org")
    assert d.from_addr == "me@x.org"    # never the stored From
    assert d.subject == "Pl\u00e4ne" and d.body.strip() == "half written"
    assert d.in_reply_to == "<m1@x.org>" and d.references == "<m0@x.org> <m1@x.org>"
    assert [(n, b) for n, b, _m in d.attachments] == [("a.txt", b"data")]
    raw, env_from, rcpts = build_message(d)
    assert env_from == "me@x.org"
    assert rcpts == ["b@x.org", "c@x.org", "d@x.org", "e@x.org"]
    assert b"Bcc" not in raw and b"<e@x.org>" not in raw   # Bcc stays hidden


def test_edit_drops_control_characters_but_keeps_bad_addresses_refused():
    orig = render_message(b"From: x@x.org\r\nTo: not an address\r\n"
                          b"Subject: a\x1b[31mb\x07\r\n\r\nbody\r\n")
    d = make_edit(orig, "me@x.org")
    assert d.subject == "a[31mb"
    with pytest.raises(ComposeError):
        build_message(d)
    d.to = ["ok@x.org"]
    build_message(d)


def test_draft_may_be_unfinished_and_round_trips():
    d = Draft(from_addr="me@x.org", subject="wip", body="half\n")
    with pytest.raises(ComposeError):
        build_message(d)                # no recipients: cannot be sent
    assert parse(build_draft(d))["Subject"] == "wip"
    d.bcc, d.cc = ["e@x.org"], ["Carol <c@x.org>"]
    back = make_edit(render_message(build_draft(d)), "me@x.org")
    assert back.bcc == ["e@x.org"] and back.cc == ["Carol <c@x.org>"]
    assert back.body.strip() == "half"
    with pytest.raises(ComposeError):   # header injection is refused here too
        build_draft(Draft(from_addr="me@x.org", subject="a\r\nBcc: x@y.org"))
    with pytest.raises(ComposeError):
        build_draft(Draft(from_addr="me@x.org", to=["not an address"]))


def test_reply_to_a_name_with_a_comma():
    """An encoded name holding a comma must stay one address."""
    orig = render_message(
        b"From: =?UTF-8?Q?M=C3=BCller=2C_Hans?= <hans@x.org>\r\n"
        b"To: me@x.org, =?UTF-8?Q?Rossi=2C?= =?UTF-8?Q?_Anna?= <anna@x.org>\r\n"
        b"Subject: hi\r\nMessage-ID: <1@x.org>\r\n\r\nbody\r\n")
    assert orig.sender == '"M\u00fcller, Hans" <hans@x.org>'
    d = make_reply(orig, "me@x.org", reply_all=True)
    assert d.to == ['"M\u00fcller, Hans" <hans@x.org>']
    assert d.cc == ['"Rossi, Anna" <anna@x.org>']     # readable, not =?utf-8?
    raw, _, rcpts = build_message(d)
    assert rcpts == ["hans@x.org", "anna@x.org"]
    # and a draft saved with such a recipient can be edited and sent
    edit = make_edit(render_message(build_draft(d)), "me@x.org")
    assert build_message(edit)[2] == ["hans@x.org", "anna@x.org"]


def test_reply_to_the_mailing_list():
    orig = render_message(
        b"From: Bob <bob@x.org>\r\nTo: Devs <devs@lists.x.org>\r\nCc: dee@x.org\r\n"
        b"Reply-To: bob@x.org\r\nSubject: Plans\r\nMessage-ID: <m1@x.org>\r\n"
        b"List-Post: <mailto:devs@lists.x.org>\r\n\r\nbody\r\n")
    assert list_address(orig) == "devs@lists.x.org"
    d = make_reply(orig, "me@x.org", to_list=True)
    assert d.to == ["devs@lists.x.org"] and d.cc == []
    assert d.subject == "Re: Plans" and d.in_reply_to == "<m1@x.org>"
    assert build_message(d)[2] == ["devs@lists.x.org"]
    plain = render_message(b"From: bob@x.org\r\nSubject: hi\r\n\r\nx")
    assert list_address(plain) == ""
    with pytest.raises(ComposeError):
        make_reply(plain, "me@x.org", to_list=True)
