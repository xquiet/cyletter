# SPDX-License-Identifier: GPL-3.0-or-later
"""Derive list-view fields from raw RFC 5322 bytes. Never raises on bad mail.

Uses the legacy (compat32) parser on purpose: it keeps headers as plain
strings, which is several times faster than policy.default's structured
headers, and this runs once per message during sync. Full-fidelity parsing
for display lives in cyletter.core.mime.render.
"""

import hashlib
import logging
import re
from dataclasses import dataclass
from email import policy
from email.header import decode_header, make_header
from email.parser import BytesHeaderParser, BytesParser
from email.utils import parsedate_to_datetime

log = logging.getLogger(__name__)

PREVIEW_CHARS = 200
MAX_BODY_CHARS = 1_000_000          # indexed text is capped, the raw stays whole
# "[^<>]", not "[^>]": on a run of "<" without ">" the latter scans to the end
# of the text from every "<", which is quadratic (minutes for 1 MB of "<").
_TAG_RE = re.compile(r"<[^<>]*>")
_PARSER = BytesParser(policy=policy.compat32)
_HEADER_PARSER = BytesHeaderParser(policy=policy.compat32)


@dataclass
class MessageInfo:
    rfc822_hash: str
    size: int
    date: int | None
    subject: str
    sender: str
    recipients: str
    msgid: str | None
    in_reply_to: str | None
    preview: str
    body_text: str
    has_attach: bool


def _hdr(msg, name):
    value = msg.get(name)
    if value is None:
        return ""
    try:
        text = " ".join(str(value).split())
        if "=?" in text:
            try:
                text = str(make_header(decode_header(text)))
            except Exception:
                pass
        return text
    except Exception:
        return ""


def _part_text(part):
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        return ""
    if not payload:
        return ""
    for charset in (part.get_content_charset(), "utf-8"):
        try:
            return payload[:MAX_BODY_CHARS * 4].decode(charset or "utf-8", "replace")
        except (LookupError, TypeError):
            continue
    return payload.decode("latin-1")


def parse_info(raw: bytes) -> MessageInfo:
    try:
        msg = _PARSER.parsebytes(raw)
    except Exception as exc:    # e.g. RecursionError on absurdly nested multipart
        log.debug("index: %s while parsing; headers only", type(exc).__name__)
        msg = _HEADER_PARSER.parsebytes(raw)        # headers only: no recursion
    date = None
    try:
        date = int(parsedate_to_datetime(msg.get("Date", "")).timestamp())
    except Exception:
        pass

    plain = html = None
    has_attach = False
    try:
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = part.get_content_disposition()
            if disposition == "attachment" or (
                    part.get_filename() and part.get("Content-ID") is None):
                has_attach = True
                continue
            ctype = part.get_content_type()
            if ctype == "text/plain" and plain is None:
                plain = _part_text(part)
            elif ctype == "text/html" and html is None:
                html = _part_text(part)
    except Exception as exc:
        log.debug("index: %s while walking parts", type(exc).__name__)
    if plain:
        body_text = plain
    elif html:
        body_text = _TAG_RE.sub(" ", html)
    else:
        body_text = ""
    body_text = body_text[:MAX_BODY_CHARS]

    return MessageInfo(
        rfc822_hash=hashlib.sha256(raw).hexdigest(),
        size=len(raw),
        date=date,
        subject=_hdr(msg, "Subject"),
        sender=_hdr(msg, "From"),
        recipients=", ".join(x for x in (_hdr(msg, "To"), _hdr(msg, "Cc")) if x),
        msgid=_hdr(msg, "Message-ID") or None,
        in_reply_to=_hdr(msg, "In-Reply-To") or None,
        preview=" ".join(body_text.split())[:PREVIEW_CHARS],
        body_text=body_text,
        has_attach=has_attach,
    )
