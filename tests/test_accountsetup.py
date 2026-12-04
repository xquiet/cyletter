# SPDX-License-Identifier: GPL-3.0-or-later
import pytest

from cyletter.app import accountsetup as a
from cyletter.app.config import ConfigError


def test_guess_known_and_unknown_domains():
    g = a.guess("Me@Gmail.com")
    assert (g.sign_in, g.imap_host, g.smtp_host) == \
        ("google", "imap.gmail.com", "smtp.gmail.com")
    m = a.guess("me@outlook.com")
    assert m.sign_in == "microsoft" and m.imap_host == "outlook.office365.com"
    o = a.guess("me@example.org")
    assert (o.sign_in, o.imap_host, o.smtp_host, o.imap_port, o.smtp_port) == \
        ("password", "imap.example.org", "smtp.example.org", 993, 587)


@pytest.mark.parametrize("bad", ["", "nobody", "a@b", "a b@x.org", "a@x.org, b@x.org",
                                 "<a@x.org>", "a@x..org\n"])
def test_guess_rejects_garbage_addresses(bad):
    assert a.guess(bad).imap_host == ""


def test_to_config_password_account():
    f = a.guess("me@example.org")
    f.password = "pw"
    cfg = a.to_config(f)
    assert (cfg.name, cfg.username, cfg.host, cfg.port, cfg.security) == \
        ("me@example.org", "me@example.org", "imap.example.org", 993, "tls")
    assert cfg.can_send and cfg.auth == "password"


def test_to_config_oauth_needs_client_id():
    f = a.guess("me@gmail.com")
    with pytest.raises(ConfigError, match="client id"):
        a.to_config(f)
    f.oauth_client_id = "cid"
    cfg = a.to_config(f)
    assert cfg.auth == "oauth2" and cfg.oauth().saves_sent_copy


@pytest.mark.parametrize("change,msg", [
    (dict(email="nope"), "e-mail"),
    (dict(password=""), "password"),
    (dict(imap_host=" "), "IMAP"),
    (dict(smtp_host=""), "SMTP"),
    (dict(imap_security="none"), "security"),
    (dict(imap_port=0), "port"),
    (dict(sign_in="kerberos"), "sign in"),
])
def test_to_config_errors_are_sentences(change, msg):
    f = a.guess("me@example.org")
    f.password = "pw"
    for k, v in change.items():
        setattr(f, k, v)
    with pytest.raises(ConfigError, match="(?i)" + msg):
        a.to_config(f)
