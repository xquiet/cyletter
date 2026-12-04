# SPDX-License-Identifier: GPL-3.0-or-later
"""Toolkit-free account setup: the form, server guessing, validation.

The GUI wizard fills an ``AccountForm``; everything that can be decided without
a toolkit lives here so it is tested without a window.
"""

import logging
import re
from dataclasses import dataclass

from cyletter.core.oauth import get_provider

from .config import AccountConfig, ConfigError

log = logging.getLogger(__name__)

SIGN_IN = ("password", "google", "microsoft")

# domain -> sign-in method; their servers come from the OAuth provider
KNOWN_DOMAINS = {
    "gmail.com": "google", "googlemail.com": "google",
    "outlook.com": "microsoft", "hotmail.com": "microsoft",
    "live.com": "microsoft", "msn.com": "microsoft",
}
_EMAIL = re.compile(r"[^@\s<>\",;]+@((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+"
                    r"[A-Za-z]{2,})")


@dataclass
class AccountForm:
    email: str = ""
    name: str = ""                  # account name; defaults to the address
    display_name: str = ""
    sign_in: str = "password"       # password | google | microsoft
    password: str = ""
    oauth_client_id: str = ""
    oauth_client_secret: str = ""
    username: str = ""              # empty = the address
    imap_host: str = ""
    imap_port: int = 993
    imap_security: str = "tls"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: str = "starttls"


def email_domain(address):
    m = _EMAIL.fullmatch(address.strip())
    return m.group(1).lower() if m else None


def guess(address):
    """Best guess of an AccountForm from an address alone (no network)."""
    domain = email_domain(address)
    if domain is None:
        return AccountForm(email=address.strip())
    form = AccountForm(email=address.strip(), name=address.strip())
    method = KNOWN_DOMAINS.get(domain)
    if method:
        p = get_provider(method)
        form.sign_in = method
        form.imap_host, form.imap_port = p.imap_host, p.imap_port
        form.smtp_host, form.smtp_port = p.smtp_host, p.smtp_port
        form.smtp_security = p.smtp_security
    else:
        form.imap_host, form.smtp_host = "imap." + domain, "smtp." + domain
    log.info("server guess: %s, IMAP %s, SMTP %s", method or "usual host names",
             form.imap_host, form.smtp_host)
    return form


def to_config(form: AccountForm) -> AccountConfig:
    """Validate the form and build the account; raises ConfigError with a
    sentence fit for the user."""
    if email_domain(form.email) is None:
        raise ConfigError("enter a valid e-mail address")
    if form.sign_in not in SIGN_IN:
        raise ConfigError("choose how to sign in")
    if not form.imap_host.strip():
        raise ConfigError("IMAP server is missing")
    if not form.smtp_host.strip():
        raise ConfigError("SMTP server is missing")
    oauth = form.sign_in != "password"
    if oauth and not form.oauth_client_id.strip():
        raise ConfigError("%s sign-in needs a client id that you register "
                          "yourself; Help > Manual says how"
                          % form.sign_in.capitalize())
    if not oauth and not form.password:
        raise ConfigError("enter the password")
    kw = {}
    if oauth:
        kw = dict(auth="oauth2", oauth_provider=form.sign_in,
                  oauth_client_id=form.oauth_client_id.strip())
    cfg = AccountConfig(
        form.name.strip() or form.email.strip(), form.imap_host.strip(),
        form.username.strip() or form.email.strip(), int(form.imap_port),
        form.imap_security, False, form.email.strip(), form.display_name.strip(),
        form.smtp_host.strip(), int(form.smtp_port), form.smtp_security, "", **kw)
    cfg.validate()
    return cfg
