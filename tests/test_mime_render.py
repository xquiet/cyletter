# SPDX-License-Identifier: GPL-3.0-or-later
from email.message import EmailMessage

from cyletter.core.mime import render_message

PNG = b"\x89PNG\r\n\x1a\n" + b"x" * 20


def test_plain_only():
    m = EmailMessage()
    m["Subject"], m["From"] = "Hi <b>", "a@x.org"
    m.set_content("line <1>\nline 2")
    r = render_message(m.as_bytes())
    assert r.subject == "Hi <b>" and not r.has_html
    assert r.text.startswith("line <1>")
    assert "&lt;1&gt;" in r.html and "<b>" not in r.html


def test_html_alternative_and_cid_and_attachment():
    m = EmailMessage()
    m["Subject"] = "x"
    m.set_content("plain version")
    m.add_alternative('<p>Hello <img src="cid:logo@x"></p>', subtype="html")
    m.get_payload()[1].add_related(PNG, "image", "png", cid="<logo@x>")
    m.add_attachment(b"%PDF", maintype="application", subtype="pdf",
                     filename="doc.pdf")
    r = render_message(m.as_bytes())
    assert r.has_html and "Hello" in r.html and r.text == "plain version\n"
    assert r.cids["logo@x"] == (PNG, "image/png")
    assert [(a.name, a.size) for a in r.attachments] == [("doc.pdf", 4)]


def test_html_only_gets_text_view():
    m = EmailMessage()
    m.set_content("<html><style>p{}</style><p>Hi&amp;bye</p><p>two</p></html>",
                  subtype="html")
    r = render_message(m.as_bytes())
    assert r.has_html and r.text == "Hi&bye\ntwo"


def test_garbage_and_bad_charset_never_raise():
    r = render_message(b"\xff\xfe\x00 not mail at all")
    assert r.html
    r = render_message(b"Content-Type: text/plain; charset=bogus-9\r\n\r\nbody \xe9\r\n")
    assert "body" in r.text
    assert render_message(b"").html is not None
