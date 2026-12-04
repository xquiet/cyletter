# SPDX-License-Identifier: GPL-3.0-or-later
"""The log never holds a secret or mail content, even at DEBUG with the
protocol trace on, and hostile server text cannot forge records."""

import logging
import re

import pytest

from cyletter.app import cli, logsetup
from cyletter.app.config import Paths
from cyletter.app.logsetup import redact, setup_logging
from cyletter.app.secrets import MemoryStore, RedactingStore
from cyletter.core.imap import utf7
from cyletter.core.oauth import TokenSet
from cyletter.core.store import kdf
from tests.fakeoauth import FakeOAuth
from tests.test_cli import MAIL, ServerThread


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


@pytest.fixture(autouse=True)
def reset_logging(monkeypatch):
    for var in (logsetup.LEVEL_ENV, logsetup.FILE_ENV, logsetup.TRACE_ENV):
        monkeypatch.delenv(var, raising=False)
    yield
    root = logging.getLogger(logsetup.ROOT)
    for h in logsetup._handlers:
        root.removeHandler(h)
        h.close()
    logsetup._handlers.clear()
    logging.getLogger(logsetup.WIRE).setLevel(logging.NOTSET)
    with logsetup._secrets_lock:
        logsetup._secrets.clear()


@pytest.mark.parametrize("text, leaked", [
    ("E0001 LOGIN ada hunter2", "hunter2"),
    ('E0001 LOGIN "ada x" "pa ss\\"w"', "pa ss"),
    ("E0002 AUTHENTICATE XOAUTH2 dXNlcj1hZGEBYXV0aD1CZWFyZXI=", "dXNlcj1h"),
    ("AUTH PLAIN AGFkYQBodW50ZXIy", "AGFkYQ"),
    ("AUTH XOAUTH2 dXNlcj1hZGE=", "dXNlcj1h"),
    ("user=ada\x01auth=Bearer ya29.a0-Token_x==\x01\x01", "ya29"),
    ('{"access_token": "tok-123", "expires_in": 3599}', "tok-123"),
    ('{"refresh_token":"rt-456"}', "rt-456"),
    ("grant_type=refresh_token&refresh_token=rt-789&client_secret=cs-1", "rt-789"),
    ("grant_type=refresh_token&refresh_token=rt-789&client_secret=cs-1", "cs-1"),
    ("GET /callback?state=s1&code=4/0AbCd-code&scope=mail", "0AbCd"),
    ("Authorization: Bearer abc.def", "abc.def"),
    ("authorization: Basic Zm9vOmJhcg==", "Zm9vOmJhcg"),
])
def test_patterns_redact(text, leaked):
    assert leaked not in redact(text)


@pytest.mark.parametrize("text", [
    "login as 'ada' refused (LOGIN): NO bad credentials",
    "127.0.0.1: logged in as 'ada' (XOAUTH2)",
    "LOGINDISABLED",
    "250-AUTH PLAIN LOGIN XOAUTH2",
    "250 fake\nAUTH PLAIN XOAUTH2\n8BITMIME",
    "status code 200",
    "'INBOX': full listing, +1 -0, 0 flag change(s), 0.1 s",
])
def test_patterns_leave_ordinary_text_alone(text):
    assert redact(text) == text


def test_redacting_store_registers_what_passes_through():
    inner = MemoryStore()
    inner.set("imap:home", "stored-password")
    store = RedactingStore(inner)
    assert store.get("imap:home") == "stored-password"
    store.set("oauth:work", TokenSet("access-tok-1", "refresh-tok-1", 0).dumps())
    store.set("oauthsecret:work", "client-secret-1")
    assert inner.get("oauthsecret:work") == "client-secret-1"
    text = redact("stored-password access-tok-1 refresh-tok-1 client-secret-1")
    assert text == "*** *** *** ***"


def test_app_wraps_the_store_once(tmp_path):
    store = MemoryStore()
    app = cli.App(Paths(tmp_path / "c.toml", tmp_path / "a"), store)
    assert isinstance(app.secrets, RedactingStore) and app.secrets.inner is store
    again = cli.App(app.paths, app.secrets)
    assert again.secrets is app.secrets


def test_trace_is_off_even_at_debug(tmp_path, monkeypatch):
    monkeypatch.delenv(logsetup.TRACE_ENV, raising=False)
    paths = Paths(tmp_path / "c.toml", tmp_path / "a")
    setup_logging(paths, level="DEBUG")
    assert not logsetup.wire_trace()
    logging.getLogger(logsetup.WIRE).debug("C: E0001 NOOP")
    logging.getLogger("cyletter.x").debug("ordinary debug")
    for h in logsetup._handlers:
        h.flush()
    text = (paths.log_dir / "cyletter.log").read_text()
    assert "ordinary debug" in text and "NOOP" not in text


def test_trace_switch_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv(logsetup.TRACE_ENV, "1")
    paths = Paths(tmp_path / "c.toml", tmp_path / "a")
    setup_logging(paths)                        # INFO, yet the trace is on
    assert logsetup.wire_trace()
    for h in logsetup._handlers:
        h.flush()
    assert "protocol trace is on" in (paths.log_dir / "cyletter.log").read_text()


def test_full_session_at_debug_with_trace_leaks_nothing(tmp_path, monkeypatch):
    """Password account and OAuth account, sync, send, all at DEBUG with the
    protocol trace on: no credential, mail text or address in any log file."""
    home = tmp_path / "home"
    monkeypatch.setenv("CYLETTER_HOME", str(home))
    monkeypatch.setenv("CYLETTER_PASSPHRASE", "archive-pass-31")
    monkeypatch.setenv("CYLETTER_IMAP_PASSWORD", "imap-pass-4242")
    monkeypatch.setenv("CYLETTER_OAUTH_CLIENT_SECRET", "client-secret-77")
    monkeypatch.delenv("CYLETTER_CAFILE", raising=False)
    monkeypatch.setattr(cli, "setup_logging", lambda paths, *a, **k: setup_logging(
        paths, level="DEBUG", trace=True))
    secrets = MemoryStore()
    oauth = FakeOAuth(client_secret="client-secret-77")

    def run(*argv, opener=None):
        return cli.main(list(argv), paths=Paths.default(), secrets=secrets,
                        out=lambda *a: None, opener=opener, prompt=lambda p: "")
    try:
        with ServerThread(tmp_path) as server:
            monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
            server.srv.users["ada"] = server.smtp.users["ada"] = "imap-pass-4242"
            server.srv.oauth_tokens = oauth.issued
            server.smtp.oauth_tokens = oauth.issued
            oauth.user = "ada"
            server.srv.box(utf7.encode("Evil\x1b[2J\u202eName"))
            server.deliver("INBOX", MAIL)
            assert run("init") == 0
            assert run("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
                       "--port", str(server.srv.port), "--email", "ada@x.org",
                       "--smtp-host", "127.0.0.1", "--smtp-port", str(server.smtp.port),
                       "--smtp-security", "tls") == 0
            assert run("account", "add", "work", "--host", "127.0.0.1", "--port",
                       str(server.srv.port), "--user", "ada", "--auth", "oauth2",
                       "--oauth-provider", "custom", "--oauth-client-id", "cid",
                       "--oauth-auth-url", oauth.auth_url,
                       "--oauth-token-url", oauth.token_url, "--oauth-scope", "mail",
                       "--email", "ada@x.org", "--smtp-host", "127.0.0.1",
                       "--smtp-port", str(server.smtp.port), "--smtp-security", "tls",
                       opener=oauth.browser()) == 0
            assert run("sync") == 0
            for account in ("home", "work"):
                assert run("compose", "--account", account, "--to", "bob@x.org",
                           "--subject", "Secret plans", "-m", "Meet at noon") == 0
            secrets.set("oauth:work", TokenSet("at-expired", "rt1", 1.0).dumps())
            assert run("sync") == 0                 # refresh, send both, file copies
            assert len(server.smtp.messages) == 2
    finally:
        oauth.stop()

    logs = sorted((home / "logs").glob("cyletter.log*"))
    text = "".join(p.read_text(encoding="utf-8") for p in logs)
    # the session really was traced
    for expected in ("cyletter.wire", "LOGIN ***", "AUTHENTICATE XOAUTH2 ***",
                     "AUTH XOAUTH2 ***", "{%d bytes}" % len(MAIL), "mail from:<(address)>",
                     "access token refreshed", "browser sign-in finished"):
        assert expected in text, expected
    for leaked in ("archive-pass-31", "imap-pass-4242", "client-secret-77",
                   "Hello wumpus", "quick brown fox", "Secret plans", "Meet at noon",
                   "ada@x.org", "bob@x.org", "me@x.org"):
        assert leaked not in text, leaked
    for token in ("at1", "at2", "rt1", "at-expired"):
        assert not re.search(r"(?<![\w-])%s(?![\w-])" % token, text), token
    # hostile folder name: escaped, on one line, no terminal control
    assert "\x1b" not in text and "\u202e" not in text
    record = re.compile(r"^\d{4}-\d\d-\d\dT")
    assert all(record.match(l) or l.startswith(logsetup.INDENT)
               for l in text.splitlines())
