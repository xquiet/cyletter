# SPDX-License-Identifier: GPL-3.0-or-later
"""Turn raw RFC 5322 bytes into what a reading pane needs. Never raises."""

import html as _html
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser

MAX_CID_BYTES = 8 * 1024 * 1024
_IMAGE_MIMES = {"image/png", "image/jpeg", "image/jpg", "image/gif",
                "image/webp", "image/bmp"}
_TAG_RE = re.compile(r"<[^>]*>")
_STYLE_RE = re.compile(r"<(script|style)\b.*?</\1\s*>", re.I | re.S)
_BR_RE = re.compile(r"<\s*(br|/p|/div|/tr|/li|/h[1-6])\b[^>]*>", re.I)


@dataclass
class Attachment:
    name: str
    mime: str
    size: int
    data: bytes = field(default=b"", repr=False)


@dataclass
class RenderedMessage:
    subject: str = ""
    sender: str = ""
    to: str = ""
    cc: str = ""
    date: str = ""
    message_id: str = ""
    references: str = ""
    reply_to: str = ""
    html: str = ""                     # always set: real HTML or <pre> text
    text: str = ""                     # always set: plain text view
    has_html: bool = False
    cids: dict = field(default_factory=dict)       # cid -> (bytes, mime)
    attachments: list = field(default_factory=list)


def _hdr(msg, name):
    try:
        v = msg[name]
        return str(v) if v is not None else ""
    except Exception:
        return ""


def _content(part):
    """Decoded text of *part*, tolerant of unknown charsets and bad payloads."""
    try:
        return part.get_content()
    except Exception:
        pass
    try:
        payload = part.get_payload(decode=True) or b""
    except Exception:
        return ""
    for charset in (part.get_content_charset(), "utf-8"):
        try:
            return payload.decode(charset or "utf-8", "replace")
        except (LookupError, TypeError):
            continue
    return payload.decode("latin-1")


def html_to_text(markup: str) -> str:
    markup = _STYLE_RE.sub(" ", markup)
    markup = _BR_RE.sub("\n", markup)
    text = _html.unescape(_TAG_RE.sub("", markup))
    lines = [" ".join(line.split()) for line in text.splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def text_to_html(text: str) -> str:
    return ('<div style="white-space: pre-wrap; font-family: monospace">%s</div>'
            % _html.escape(text))


def render_message(raw: bytes) -> RenderedMessage:
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception:
        return RenderedMessage(text="(unparseable message)",
                               html=text_to_html("(unparseable message)"))
    out = RenderedMessage(subject=_hdr(msg, "Subject"), sender=_hdr(msg, "From"),
                          to=_hdr(msg, "To"), cc=_hdr(msg, "Cc"),
                          date=_hdr(msg, "Date"),
                          message_id=_hdr(msg, "Message-ID").strip(),
                          references=" ".join(_hdr(msg, "References").split()),
                          reply_to=_hdr(msg, "Reply-To"))
    plain = html = None
    try:
        p = msg.get_body(preferencelist=("plain",))
        plain = _content(p) if p is not None else None
        h = msg.get_body(preferencelist=("html",))
        html = _content(h) if h is not None else None
    except Exception:
        pass
    out.has_html = bool(html)
    out.text = plain if plain else (html_to_text(html) if html else "")
    out.html = html if html else text_to_html(out.text)
    try:
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            cid = (part["Content-ID"] or "").strip("<> \t\r\n") if part["Content-ID"] else ""
            if cid and ctype in _IMAGE_MIMES:
                data = part.get_payload(decode=True) or b""
                if len(data) <= MAX_CID_BYTES:
                    out.cids[cid] = (data, ctype)
            if part.is_attachment() or (part.get_filename() and not cid):
                data = part.get_payload(decode=True) or b""
                out.attachments.append(Attachment(
                    part.get_filename() or "(unnamed)", ctype, len(data), data))
    except Exception:
        pass
    return out
