# SPDX-License-Identifier: GPL-3.0-or-later
"""Turn raw RFC 5322 bytes into what a reading pane needs. Never raises."""

import html as _html
import logging
import re
from dataclasses import dataclass, field
from email import policy
from email import policy as _policy
from email.header import decode_header, make_header
from email.parser import BytesHeaderParser, BytesParser

log = logging.getLogger(__name__)

MAX_CID_BYTES = 8 * 1024 * 1024
_IMAGE_MIMES = {"image/png", "image/jpeg", "image/jpg", "image/gif",
                "image/webp", "image/bmp"}
# These run on hostile HTML and must stay linear: "[^<>]", not "[^>]", so a
# run of "<" without ">" is not scanned to the end from every "<".
_TAG_RE = re.compile(r"<[^<>]*>")
_BLOCK_RE = re.compile(r"<(script|style)\b", re.I)
_BR_RE = re.compile(r"<\s{0,8}(br|/p|/div|/tr|/li|/h[1-6])\b[^<>]*>", re.I)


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
    bcc: str = ""                      # only a stored draft or Sent copy has one
    in_reply_to: str = ""
    list_post: str = ""                # raw List-Post; see compose.list_address
    html: str = ""                     # always set: real HTML or <pre> text
    text: str = ""                     # always set: plain text view
    has_html: bool = False
    cids: dict = field(default_factory=dict)       # cid -> (bytes, mime)
    attachments: list = field(default_factory=list)


MAX_HEADER_CHARS = 4096


_ADDR_SPECIALS = set('()<>[]:;@\\,"')


def _requoted(chunks) -> str:
    """Text of an address header from its decoded RFC 2047 chunks, safe to
    parse again.

    An encoded word may hold a comma, a quote or an angle bracket ("Müller,
    Hans"). Decoded bare, it would split the name into two addresses for
    whoever parses the header text later (a reply), and could show an address
    that is not the real one. Such a word becomes a quoted string, or is
    escaped when it already stands inside one.
    """
    out, in_quotes, word = [], False, ""

    def flush():
        nonlocal word
        if in_quotes or _ADDR_SPECIALS & set(word):
            word = word.replace("\\", "\\\\").replace('"', '\\"')
            if not in_quotes:
                word = '"%s"' % word
        out.append(word)
        word = ""
    for chunk, charset in chunks:
        if charset is not None:         # adjacent encoded words are one word
            word += chunk.decode(charset, "replace")
            continue
        if word:
            flush()
        plain = chunk.decode("ascii", "replace") if isinstance(chunk, bytes) \
            else chunk
        if plain.replace('\\"', "").count('"') % 2:
            in_quotes = not in_quotes
        out.append(plain)
    if word:
        flush()
    return "".join(out)


def _hdr(msg, name, addresses=False):
    """Header text decoded cheaply (compat32 strings); capped in length.

    Structured header parsing (policy.default) is quadratic on address-list
    bombs, so display headers never go through it. *addresses*: the header
    is an address list, see `_requoted`.
    """
    try:
        v = msg.get(name)
        if v is None:
            return ""
        text = " ".join(str(v).split())
        if "=?" in text:
            try:
                chunks = decode_header(text[:MAX_HEADER_CHARS * 4])
                text = _requoted(chunks) if addresses else str(make_header(chunks))
            except Exception:
                pass
        return text[:MAX_HEADER_CHARS]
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


def _without_blocks(markup: str) -> str:
    """*markup* without its <script> and <style> elements, in one pass.

    An element that is never closed takes the rest of the text with it, as
    in a browser; that also keeps a mail made of unclosed "<script" from
    costing a search to the end for each of them.
    """
    out, pos, lower = [], 0, None
    for m in _BLOCK_RE.finditer(markup):
        if m.start() < pos:
            continue                    # inside a block already dropped
        if lower is None:
            lower = markup.lower()
        out.append(markup[pos:m.start()])
        end = lower.find("</" + m.group(1).lower(), m.end())
        if end < 0:
            pos = len(markup)
            break
        close = markup.find(">", end)
        pos = len(markup) if close < 0 else close + 1
        out.append(" ")
    out.append(markup[pos:])
    return "".join(out)


def html_to_text(markup: str) -> str:
    markup = _without_blocks(markup)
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
    except Exception as exc:    # RecursionError on absurd nesting, bad input
        log.debug("render: %s while parsing; headers only", type(exc).__name__)
        try:
            msg = BytesHeaderParser(policy=policy.default).parsebytes(raw)
        except Exception:
            msg = None
        note = "(this message is too complex to display safely)"
        if msg is None:
            return RenderedMessage(text=note, html=text_to_html(note))
        hv = BytesHeaderParser(policy=_policy.compat32).parsebytes(raw)
        out = RenderedMessage(subject=_hdr(hv, "Subject"), sender=_hdr(hv, "From", True),
                              to=_hdr(hv, "To", True), cc=_hdr(hv, "Cc", True),
                              date=_hdr(hv, "Date"))
        out.text, out.html = note, text_to_html(note)
        return out
    try:
        hv = BytesHeaderParser(policy=_policy.compat32).parsebytes(raw)
    except Exception:
        hv = msg
    out = RenderedMessage(subject=_hdr(hv, "Subject"), sender=_hdr(hv, "From", True),
                          to=_hdr(hv, "To", True), cc=_hdr(hv, "Cc", True),
                          date=_hdr(hv, "Date"),
                          message_id=_hdr(hv, "Message-ID").strip(),
                          references=" ".join(_hdr(hv, "References").split()),
                          reply_to=_hdr(hv, "Reply-To", True), bcc=_hdr(hv, "Bcc", True),
                          in_reply_to=_hdr(hv, "In-Reply-To").strip(),
                          list_post=_hdr(hv, "List-Post"))
    plain = html = None
    try:
        p = msg.get_body(preferencelist=("plain",))
        plain = _content(p) if p is not None else None
        h = msg.get_body(preferencelist=("html",))
        html = _content(h) if h is not None else None
    except Exception as exc:
        log.debug("render: %s while extracting the body", type(exc).__name__)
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
    except Exception as exc:
        log.debug("render: %s while listing parts", type(exc).__name__)
    return out
