# SPDX-License-Identifier: GPL-3.0-or-later
# Reference (slow, policy.default) implementation kept to cross-check mimeinfo.
"""Derive list-view fields from raw RFC 5322 bytes. Never raises on bad mail."""

import hashlib
import re
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime

PREVIEW_CHARS = 200
_TAG_RE = re.compile(r"<[^>]*>")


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
    try:
        return str(msg[name]) if msg[name] is not None else ""
    except Exception:
        return ""


def parse_info(raw: bytes) -> MessageInfo:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    date = None
    try:
        date = int(parsedate_to_datetime(_hdr(msg, "Date")).timestamp())
    except Exception:
        pass
    body_text = ""
    try:
        part = msg.get_body(preferencelist=("plain", "html"))
        if part is not None:
            body_text = part.get_content()
            if part.get_content_type() == "text/html":
                body_text = _TAG_RE.sub(" ", body_text)
    except Exception:
        pass
    try:
        has_attach = any(True for _ in msg.iter_attachments())
    except Exception:
        has_attach = False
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
