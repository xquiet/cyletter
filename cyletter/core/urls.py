# SPDX-License-Identifier: GPL-3.0-or-later
"""Describe a link target for the confirmation dialog, flagging look-alikes."""

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .textsafe import safe_label

_JUNK = re.compile(r"[\x00-\x20\x7f-\x9f​-‏‪-‮⁦-⁩﻿]")


@dataclass
class LinkInfo:
    url: str                       # cleaned, what would be opened
    shown: str                     # safe to show in a label
    scheme: str = ""
    host: str = ""                 # as it will be resolved (ASCII / punycode)
    warnings: list = field(default_factory=list)

    @property
    def openable(self) -> bool:
        return self.scheme in ("http", "https", "mailto") and bool(self.url)


# What a host name may hold once it is ASCII. Anything else ("%2e", a space,
# a quote) is read one way here and another way by a browser.
_HOST_RE = re.compile(r"[a-z0-9]([a-z0-9._-]*[a-z0-9.])?\Z")


def _host_ascii(host: str):
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return None


def describe_link(url: str) -> LinkInfo:
    raw = str(url or "")
    cleaned = _JUNK.sub("", raw)
    info = LinkInfo(url=cleaned, shown=safe_label(cleaned))
    if cleaned != raw:
        info.warnings.append("the link contains hidden or control characters")
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        info.warnings.append("the link is malformed")
        info.url = ""
        return info
    info.scheme = parts.scheme.lower()
    if info.scheme not in ("http", "https", "mailto"):
        info.warnings.append("unsupported link type: %s" % (info.scheme or "relative"))
        info.url = ""
        return info
    if info.scheme == "mailto":
        return info
    if "\\" in parts.netloc:
        # Browsers read "\" as "/" in http(s) links, urlsplit does not: in
        # https://evil.example\@bank.example/ this code sees bank.example and
        # a browser opens evil.example. No honest link has one there.
        info.warnings.append("the site name contains a backslash, which "
                             "hides the site the link really opens")
        info.url = ""
        return info
    host = parts.hostname or ""
    if "@" in parts.netloc:
        info.warnings.append(
            "the text before '@' is a user name, not the site: the real host is %s" % host)
    if not host:
        info.warnings.append("the link has no host")
        info.url = ""
        return info
    if any(ord(c) > 127 for c in host):
        ascii_host = _host_ascii(host)
        info.host = ascii_host or host
        info.warnings.append("the host uses non-ASCII characters and may imitate "
                             "another site; it resolves as %s" % info.host)
    else:
        info.host = host.lower()
        labels = [l for l in info.host.split(".") if l.startswith("xn--")]
        if labels:
            try:
                shown = info.host.encode("ascii").decode("idna")
                info.warnings.append("international host name (%s) that may imitate "
                                     "another site" % shown)
            except UnicodeError:
                info.warnings.append("malformed international host name")
    try:
        ipaddress.ip_address(info.host.strip("[]"))
        info.warnings.append("the link points to a bare IP address")
    except ValueError:
        if not _HOST_RE.match(info.host):
            info.warnings.append("the host name contains characters that "
                                 "are not allowed in one")
            info.url = ""
            return info
    if parts.port not in (None, 80, 443):
        info.warnings.append("unusual port %s" % parts.port)
    return info
