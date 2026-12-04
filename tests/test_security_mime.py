# SPDX-License-Identifier: GPL-3.0-or-later
"""Hostile mail: parsing must never raise, hang or balloon."""

import base64
import os
import random
import time

import pytest

from cyletter.core.mime import ComposeError, Draft, build_message, render_message
from cyletter.core.store.mimeinfo import parse_info

ITER = int(os.environ.get("CYLETTER_FUZZ_ITERATIONS", "4000"))
LIMIT_S = 5.0


def nested_multipart(depth):
    head = b"".join(b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i)
                    for i in range(depth))
    return b"Subject: deep\r\n" + head + b"Content-Type: text/plain\r\n\r\nleaf\r\n"


def many_parts(n):
    parts = b"".join(b"--B\r\nContent-Type: text/plain\r\n\r\np%d\r\n" % i for i in range(n))
    return (b"Subject: many\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" + parts
            + b"--B--\r\n")


HOSTILE = {
    "empty": b"",
    "nul and binary": b"\x00\xff\xfe\x00Subject: x\r\n\r\n\x00\x00",
    "no headers": b"\r\n\r\nbody only",
    "deep multipart": nested_multipart(3000),
    "very deep multipart": nested_multipart(30000),
    "many parts": many_parts(20000),
    "giant header line": b"Subject: " + b"A" * 3_000_000 + b"\r\n\r\nbody",
    "many headers": b"".join(b"X-H%d: v\r\n" % i for i in range(200000)) + b"\r\nbody",
    "giant single body line": b"Subject: s\r\n\r\n" + b"word " * 2_000_000,
    "bad base64": b"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!!@@@@====",
    "base64 bomb-ish": (b"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n"
                        + base64.b64encode(b"A" * 20_000_000)),
    "charset bomb": b"Content-Type: text/plain; charset=" + b"x" * 100000 + b"\r\n\r\nhi",
    "encoded-word bomb": b"Subject: " + b"=?utf-8?q?" + b"=C3=A8" * 50000 + b"?=\r\n\r\nx",
    "rfc2231 params": b"Content-Disposition: attachment; filename*0*=" + b"utf-8''a;" * 5000 + b"\r\n\r\nx",
    "message/rfc822 chain": b"Content-Type: message/rfc822\r\n\r\n" * 5000 + b"Subject: x\r\n\r\nend",
    "date garbage": b"Date: " + b"9" * 5000 + b"\r\nSubject: s\r\n\r\nb",
    "boundary missing": b"Content-Type: multipart/mixed\r\n\r\n--\r\n--\r\n",
    "from bomb": b"From: " + b"<a@b>, " * 100000 + b"\r\n\r\nx",
}


def timed(fn, raw):
    t = time.perf_counter()
    out = fn(raw)
    return out, time.perf_counter() - t


@pytest.mark.parametrize("name", list(HOSTILE))
def test_parse_info_survives(name):
    info, dt = timed(parse_info, HOSTILE[name])
    assert info.size == len(HOSTILE[name])
    assert len(info.body_text) <= 1_000_000 and len(info.preview) <= 200
    assert dt < LIMIT_S, "%s took %.1fs" % (name, dt)


@pytest.mark.parametrize("name", list(HOSTILE))
def test_render_survives(name):
    r, dt = timed(render_message, HOSTILE[name])
    assert isinstance(r.html, str) and isinstance(r.text, str)
    assert dt < LIMIT_S * 2, "%s took %.1fs" % (name, dt)


def test_random_mutation_fuzz_never_raises():
    rnd = random.Random(424242)
    seeds = [
        b"From: a@x.org\r\nTo: b@x.org\r\nSubject: =?utf-8?q?h=C3=A8?=\r\nDate: Sat, 17 Oct 2026 10:00:00 +0000\r\n"
        b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\n"
        b"Content-Type: multipart/alternative; boundary=YY\r\n\r\n--YY\r\nContent-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n\r\ncaff=C3=A8\r\n--YY\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n--YY--\r\n"
        b"--XX\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--XX--\r\n",
        b"Content-Type: text/plain; charset=iso-8859-1\r\nSubject: x\r\n\r\nplain \xe9\r\n",
    ]
    worst = 0.0
    for _ in range(ITER):
        raw = bytearray(rnd.choice(seeds))
        for _ in range(rnd.randint(1, 8)):
            op = rnd.choice(("flip", "del", "ins", "dup", "trunc"))
            i = rnd.randrange(len(raw) + 1)
            if op == "flip" and raw:
                raw[min(i, len(raw) - 1)] = rnd.randrange(256)
            elif op == "del" and raw:
                del raw[min(i, len(raw) - 1):min(i, len(raw) - 1) + rnd.randint(1, 20)]
            elif op == "ins":
                raw[i:i] = bytes(rnd.randrange(256) for _ in range(rnd.randint(1, 12)))
            elif op == "dup" and raw:
                j = min(i, len(raw) - 1)
                raw[j:j] = raw[j:j + rnd.randint(1, 60)]
            elif op == "trunc":
                raw = raw[:i]
        t = time.perf_counter()
        parse_info(bytes(raw))
        render_message(bytes(raw))
        worst = max(worst, time.perf_counter() - t)
    assert worst < 1.0, worst


# -- composing ------------------------------------------------------------------

INJECTION_CHARS = ["\r", "\n", "\r\n", " ", " ", "\x85", "\x0b", "\x0c",
                   "\x00", "\x1b", "%0d%0a", "\\r\\n"]


def test_compose_never_emits_extra_headers():
    rnd = random.Random(7)
    allowed = {"from", "to", "cc", "subject", "date", "message-id", "in-reply-to",
               "references", "mime-version", "content-type", "content-transfer-encoding"}
    from email import policy
    from email.parser import BytesParser
    for _ in range(ITER // 4):
        pieces = ["Hi", "Bcc: evil@x.org", "X-Evil: 1", "a@b.org", "<c@d.org>", "Ünï", " "]
        val = "".join(rnd.choice(pieces + INJECTION_CHARS) for _ in range(rnd.randint(1, 6)))
        draft = Draft(from_addr="me@x.org", to=["bob@x.org"], subject=val, body="b",
                      in_reply_to=val if rnd.random() < 0.3 else "")
        if rnd.random() < 0.3:
            draft.to = [val]
        try:
            raw, mail_from, rcpts = build_message(draft)
        except ComposeError:
            continue
        head = raw.split(b"\r\n\r\n", 1)[0]
        names = {l.split(b":", 1)[0].decode().lower() for l in head.split(b"\r\n")
                 if l and not l.startswith((b" ", b"\t"))}
        assert names <= allowed, (val, names - allowed)
        assert b"evil@x.org" not in b",".join(r.encode() for r in rcpts) or "evil@x.org" in val
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        assert msg["Bcc"] is None
        assert all("\n" not in r and "\r" not in r for r in rcpts)


@pytest.mark.parametrize("piece", ["<", "<script ", "<style>", "<br", "< ",
                                   "</script", "<!--", "<a href='"])
def test_tag_stripping_is_linear_on_hostile_html(piece):
    """1 MB of an unclosed tag start took minutes when the patterns scanned
    to the end of the text from every "<"."""
    from cyletter.core.mime.render import html_to_text
    markup = piece * (1_000_000 // len(piece))
    _, spent = timed(html_to_text, markup)
    assert spent < 2.0, spent
    raw = b"Content-Type: text/html; charset=utf-8\r\n\r\n" + markup.encode()
    _, spent = timed(parse_info, raw)
    assert spent < 2.0, spent
    _, spent = timed(render_message, raw)
    assert spent < 4.0, spent


def test_html_to_text_drops_script_and_style_blocks():
    from cyletter.core.mime.render import html_to_text
    assert html_to_text(
        "<p>Hi <b>there</b></p><STYLE type=x>p{color:red}</style >"
        "<script>alert(1)</script>after<br>line") == "Hi there\nafter\nline"
    # never closed: the rest goes with it, as in a browser
    assert html_to_text("shown<script>hidden <b>too</b>") == "shown"
    assert html_to_text("a<style>x</style>b<style>y</style>c") == "a b c"


@pytest.mark.parametrize("header, expected", [
    (b"<mailto:list@x.org?subject=Buy&bcc=spy@evil.org&body=hello>", "list@x.org"),
    (b"<mailto:list@x.org?cc=spy@evil.org>, <mailto:other@evil.org>", "list@x.org"),
    (b"<mailto:list@x.org%0D%0ABcc:spy@evil.org>", ""),
    (b"<mailto:a@x.org,spy@evil.org>", ""),
    (b"<mailto:<h1>URGENT</h1>@x.org>", ""),
    (b"<https://evil.org/post>", ""),
    (b"NO (posting not allowed)", ""),
    (b"mailto:list@x.org", ""),
    (b"<mailto:" + b"a" * 100000 + b"@x.org>", ""),
])
def test_list_post_gives_one_plain_address_or_nothing(header, expected):
    """Reply to mailing list: List-Post is hostile. Only the address of its
    first mailto: is used; its query cannot add recipients, a subject or text."""
    from cyletter.core.mime import ComposeError, build_message, list_address, make_reply
    orig = render_message(b"From: bob@x.org\r\nSubject: hi\r\nList-Post: " + header
                          + b"\r\n\r\nbody\r\n")
    assert list_address(orig) == expected
    if not expected:
        with pytest.raises(ComposeError):
            make_reply(orig, "me@x.org", to_list=True)
        return
    draft = make_reply(orig, "me@x.org", to_list=True)
    raw, _sender, rcpts = build_message(draft)
    assert rcpts == [expected] and draft.cc == [] and draft.bcc == []
    assert b"evil" not in raw and draft.subject == "Re: hi" and "hello" not in draft.body
