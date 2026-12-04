# SPDX-License-Identifier: GPL-3.0-or-later
"""IMAP modified UTF-7 mailbox names (RFC 3501 section 5.1.3)."""

import base64
import re

_ENC_RE = re.compile(r"&([^-]*)-")


def decode(name: str) -> str:
    def repl(m):
        b64 = m.group(1)
        if not b64:
            return "&"
        b64 = b64.replace(",", "/")
        b64 += "=" * (-len(b64) % 4)
        return base64.b64decode(b64).decode("utf-16-be", "replace")

    return _ENC_RE.sub(repl, name)


def encode(name: str) -> str:
    out, run = [], []

    def flush():
        if run:
            raw = "".join(run).encode("utf-16-be")
            b64 = base64.b64encode(raw).decode("ascii").rstrip("=")
            out.append("&" + b64.replace("/", ",") + "-")
            run.clear()

    for ch in name:
        if 0x20 <= ord(ch) <= 0x7E:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            run.append(ch)
    flush()
    return "".join(out)
