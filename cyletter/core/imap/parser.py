# SPDX-License-Identifier: GPL-3.0-or-later
"""IMAP response parser (RFC 3501 / 9051 syntax, tolerant of server quirks).

Literals are extracted by the reader and replaced in the line text by a
``\\x00<index>\\x00`` marker, so the scanner never needs to touch the stream.
Values: atoms and quoted strings -> ``str``; literals -> ``bytes``;
``NIL`` -> ``None``; parenthesised lists -> ``list``.
"""

import re
from dataclasses import dataclass, field

MAX_DEPTH = 32
MAX_UIDS = 1_000_000


from .errors import ProtocolError  # noqa: E402  (re-exported for callers)


@dataclass
class Response:
    kind: str                      # OK NO BAD BYE PREAUTH CONTINUE, or data name
    tag: str | None = None         # None for untagged / continuation
    number: int | None = None      # message number for EXISTS/FETCH/EXPUNGE...
    code: tuple | None = None      # (NAME, [args]) from "[NAME args]"
    text: str = ""
    data: list = field(default_factory=list)

    @property
    def is_status(self):
        return self.kind in ("OK", "NO", "BAD", "BYE", "PREAUTH")


class _Scanner:
    def __init__(self, text, literals):
        self.s = text
        self.i = 0
        self.lit = literals

    def skip_ws(self):
        while self.i < len(self.s) and self.s[self.i] == " ":
            self.i += 1

    def at_end(self):
        self.skip_ws()
        return self.i >= len(self.s)

    def peek(self):
        self.skip_ws()
        return self.s[self.i] if self.i < len(self.s) else ""

    def value(self, depth=0):
        if depth > MAX_DEPTH:
            raise ProtocolError("list nesting too deep")
        self.skip_ws()
        if self.i >= len(self.s):
            raise ProtocolError("unexpected end of response")
        ch = self.s[self.i]
        if ch == "(":
            self.i += 1
            items = []
            while True:
                self.skip_ws()
                if self.i >= len(self.s):
                    raise ProtocolError("unterminated list")
                if self.s[self.i] == ")":
                    self.i += 1
                    return items
                items.append(self.value(depth + 1))
        if ch == '"':
            return self._quoted()
        if ch == "\x00":
            end = self.s.find("\x00", self.i + 1)
            body = self.s[self.i + 1:end] if end > 0 else ""
            if not body.isdigit() or int(body) >= len(self.lit):
                raise ProtocolError("bad literal marker")
            self.i = end + 1
            return self.lit[int(body)]
        return self._atom()

    def _quoted(self):
        self.i += 1
        buf = []
        while self.i < len(self.s):
            ch = self.s[self.i]
            if ch == "\\" and self.i + 1 < len(self.s):
                buf.append(self.s[self.i + 1])
                self.i += 2
            elif ch == '"':
                self.i += 1
                return "".join(buf)
            else:
                buf.append(ch)
                self.i += 1
        raise ProtocolError("unterminated quoted string")

    def _atom(self):
        start = self.i
        while self.i < len(self.s):
            ch = self.s[self.i]
            if ch in " ()":
                break
            if ch == "[":
                depth = 0
                while self.i < len(self.s):
                    c = self.s[self.i]
                    depth += (c == "[") - (c == "]")
                    self.i += 1
                    if depth == 0:
                        break
                continue
            self.i += 1
        atom = self.s[start:self.i]
        if not atom:
            raise ProtocolError("empty atom")
        return None if atom.upper() == "NIL" else atom

    def rest(self):
        self.skip_ws()
        out = self.s[self.i:]
        self.i = len(self.s)
        return out


def _parse_code(sc):
    """If the scanner is at '[', consume a response code and return it."""
    if sc.peek() != "[":
        return None
    end = sc.s.find("]", sc.i)
    if end < 0:
        raise ProtocolError("unterminated response code")
    inner = _Scanner(sc.s[sc.i + 1:end], sc.lit)
    sc.i = end + 1
    vals = []
    while not inner.at_end():
        vals.append(inner.value())
    if not vals:
        return None
    return (str(vals[0]).upper(), vals[1:])


def parse_response(text: str, literals: list) -> Response:
    if text.startswith("+"):
        return Response("CONTINUE", text=text[1:].strip())
    sc = _Scanner(text, literals)
    if text.startswith("* "):
        sc.i = 2
        tag = None
    else:
        tag = str(sc.value())
    first = sc.value()
    number = None
    if isinstance(first, str) and first.isdigit():
        number = int(first)
        kind = str(sc.value()).upper()
    else:
        kind = str(first).upper()
    if kind in ("OK", "NO", "BAD", "BYE", "PREAUTH"):
        code = _parse_code(sc)
        return Response(kind, tag, None, code, sc.rest())
    data = []
    while not sc.at_end():
        data.append(sc.value())
    return Response(kind, tag, number, None, "", data)


def parse_uid_set(text: str) -> list[int]:
    """Expand "1:3,7,10:*"-style sets (no '*'; servers send concrete values)."""
    out: list[int] = []
    for part in text.split(","):
        if not part:
            continue
        lo, _, hi = part.partition(":")
        if not lo.isdigit() or (hi and not hi.isdigit()):
            raise ProtocolError("bad uid set: %r" % part[:40])
        a = int(lo)
        b = int(hi) if hi else a
        if a > b:
            a, b = b, a
        if len(out) + (b - a + 1) > MAX_UIDS:
            raise ProtocolError("uid set too large")
        out.extend(range(a, b + 1))
    return out


def fetch_dict(items: list) -> dict:
    """Turn a FETCH item list [name, value, name, value...] into a dict."""
    if len(items) % 2:
        raise ProtocolError("odd FETCH item list")
    return {str(k).upper(): v for k, v in zip(items[0::2], items[1::2])}


_SAFE_RE = re.compile(r'^[\x20-\x7e]*$')


def quote(s: str):
    """Format *s* as a quoted string, or bytes (to be sent as a literal)."""
    if _SAFE_RE.match(s):
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return s.encode("utf-8")
