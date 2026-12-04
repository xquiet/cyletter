# SPDX-License-Identifier: GPL-3.0-or-later
"""Provider definitions. cyletter ships no client ids: the user registers their own."""

from dataclasses import dataclass
from urllib.parse import urlsplit

from .errors import OAuthError

LOOPBACK = ("127.0.0.1", "localhost", "::1")


@dataclass(frozen=True)
class Provider:
    name: str
    auth_url: str
    token_url: str
    scope: str
    imap_host: str = ""
    imap_port: int = 993
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: str = "starttls"
    mechanism: str = "XOAUTH2"
    extra_auth: tuple = ()               # extra authorization-request parameters
    redirect_host: str = "127.0.0.1"
    client_secret_expected: bool = False
    saves_sent_copy: bool = False        # the SMTP server files Sent itself

    def validate(self):
        for what, url in (("authorization", self.auth_url), ("token", self.token_url)):
            check_endpoint(url, what)
        if self.mechanism not in ("XOAUTH2", "OAUTHBEARER"):
            raise OAuthError("mechanism must be XOAUTH2 or OAUTHBEARER")
        if not self.scope:
            raise OAuthError("no scope configured")


def check_endpoint(url, what="endpoint"):
    """https only; plain http solely for a loopback host (tests, local servers)."""
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and parts.hostname in LOOPBACK:
        return
    raise OAuthError("%s URL must be https: %r" % (what, url))


PROVIDERS = {
    "google": Provider(
        "google",
        "https://accounts.google.com/o/oauth2/v2/auth",
        "https://oauth2.googleapis.com/token",
        "https://mail.google.com/",
        imap_host="imap.gmail.com", smtp_host="smtp.gmail.com",
        extra_auth=(("access_type", "offline"), ("prompt", "consent")),
        client_secret_expected=True, saves_sent_copy=True),
    "microsoft": Provider(
        "microsoft",
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "https://outlook.office.com/IMAP.AccessAsUser.All "
        "https://outlook.office.com/SMTP.Send offline_access",
        imap_host="outlook.office365.com", smtp_host="smtp.office365.com",
        redirect_host="localhost", saves_sent_copy=True),
}


def get_provider(name):
    try:
        return PROVIDERS[name]
    except KeyError:
        raise OAuthError("unknown OAuth provider %r (known: %s, custom)" % (
            name, ", ".join(sorted(PROVIDERS)))) from None


def custom_provider(auth_url, token_url, scope, mechanism="XOAUTH2"):
    p = Provider("custom", auth_url, token_url, scope, mechanism=mechanism or "XOAUTH2")
    p.validate()
    return p
