# SPDX-License-Identifier: GPL-3.0-or-later
"""Build outgoing messages, replies and forwards. Rejects header injection."""

import mimetypes
import os
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.utils import formataddr, formatdate, getaddresses, make_msgid, parseaddr

# Everything str.splitlines() treats as a line break, plus other control codes.
_BAD_CHARS = re.compile("[\x00-\x08\x0a-\x1f\x7f\x85\u2028\u2029]")
_ADDR_RE = re.compile(r"^[^@\s<>,;\"]+@[^@\s<>,;\"]+$")
MAX_ATTACHMENT = 50 * 1024 * 1024


class ComposeError(ValueError):
    pass


@dataclass
class Draft:
    from_addr: str = ""                 # "Name <a@b>" or "a@b"
    to: list = field(default_factory=list)
    cc: list = field(default_factory=list)
    bcc: list = field(default_factory=list)
    subject: str = ""
    body: str = ""
    html: str | None = None
    attachments: list = field(default_factory=list)   # (filename, bytes, mimetype|None)
    in_reply_to: str = ""
    references: str = ""


def _clean(value, what):
    if _BAD_CHARS.search(value or ""):
        raise ComposeError("control characters in %s" % what)
    return value or ""


def parse_addresses(values, what):
    """Return ``[(display, address)]``; reject anything that is not an address."""
    joined = ", ".join(_clean(v, what) for v in values if v)
    out = []
    for display, addr in getaddresses([joined]):
        if not addr and not display:
            continue
        if not _ADDR_RE.match(addr):
            raise ComposeError("invalid address in %s: %r" % (what, addr or display))
        out.append((display, addr))
    return out


def _safe_filename(name):
    name = os.path.basename(_clean(name, "attachment name").replace("\\", "/"))
    return name or "attachment"


def _cte(text):
    """7-bit safe transfer encoding: servers without 8BITMIME must still work."""
    text = text or ""
    long_line = any(len(line) > 900 for line in text.splitlines())
    return "7bit" if text.isascii() and not long_line else "quoted-printable"


def build_message(draft: Draft):
    """Return ``(raw_bytes, envelope_from, recipients)``."""
    try:
        return _build_message(draft)
    except ComposeError:
        raise
    except (ValueError, TypeError, UnicodeError) as exc:   # header policy refusals
        raise ComposeError("cannot build message: %s" % exc) from exc


def _build_message(draft: Draft):
    frm = parse_addresses([draft.from_addr], "From")
    if len(frm) != 1:
        raise ComposeError("exactly one From address required")
    to = parse_addresses(draft.to, "To")
    cc = parse_addresses(draft.cc, "Cc")
    bcc = parse_addresses(draft.bcc, "Bcc")
    if not (to or cc or bcc):
        raise ComposeError("no recipients")

    msg = EmailMessage(policy=policy.SMTP)
    msg["From"] = formataddr(frm[0])
    if to:
        msg["To"] = ", ".join(formataddr(a) for a in to)
    if cc:
        msg["Cc"] = ", ".join(formataddr(a) for a in cc)
    msg["Subject"] = _clean(draft.subject, "Subject")
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=frm[0][1].split("@", 1)[1])
    if draft.in_reply_to:
        msg["In-Reply-To"] = _clean(draft.in_reply_to, "In-Reply-To")
    if draft.references:
        msg["References"] = _clean(draft.references, "References")
    msg["MIME-Version"] = "1.0"
    msg.set_content(draft.body or "", cte=_cte(draft.body))
    if draft.html:
        msg.add_alternative(draft.html, subtype="html", cte=_cte(draft.html))
    for filename, data, mime in draft.attachments:
        if len(data) > MAX_ATTACHMENT:
            raise ComposeError("attachment too large: %s" % filename)
        fname = _safe_filename(filename)
        ctype = mime or mimetypes.guess_type(fname)[0] or "application/octet-stream"
        maintype, _, subtype = ctype.partition("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype or "octet-stream",
                           filename=fname)
    recipients = []
    for _d, addr in to + cc + bcc:
        if addr.lower() not in {r.lower() for r in recipients}:
            recipients.append(addr)
    return msg.as_bytes(), frm[0][1], recipients


# -- replies and forwards -----------------------------------------------------

def _prefixed(subject, prefix):
    subject = (subject or "").strip()
    if re.match(r"(?i)^%s:" % re.escape(prefix), subject):
        return subject
    return "%s: %s" % (prefix, subject)


def _quote(text):
    return "\n".join(("> " + line) if line else ">" for line in text.splitlines())


def make_reply(original, from_addr, *, reply_all=False, my_addresses=()):
    """Draft replying to *original* (a RenderedMessage)."""
    mine = {a.lower() for a in my_addresses} | {parseaddr(from_addr)[1].lower()}
    to = [original.reply_to or original.sender]
    cc = []
    if reply_all:
        seen = {a for _d, a in parse_addresses(to, "To")}
        for d, a in parse_addresses([original.to, original.cc], "Cc"):
            if a.lower() not in mine and a not in seen:
                cc.append(formataddr((d, a)))
                seen.add(a)
    refs = (original.references + " " + original.message_id).strip()
    body = "\n\nOn %s, %s wrote:\n%s\n" % (original.date, original.sender,
                                          _quote(original.text))
    return Draft(from_addr=from_addr, to=to, cc=cc,
                 subject=_prefixed(original.subject, "Re"), body=body,
                 in_reply_to=original.message_id, references=refs)


def make_forward(original, from_addr):
    head = ("\n\n---------- Forwarded message ----------\nFrom: %s\nDate: %s\n"
            "Subject: %s\nTo: %s\n\n" % (original.sender, original.date,
                                         original.subject, original.to))
    return Draft(from_addr=from_addr, subject=_prefixed(original.subject, "Fwd"),
                 body=head + original.text)
