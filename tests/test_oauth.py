# SPDX-License-Identifier: GPL-3.0-or-later
import asyncio
import base64
import hashlib
import http.client
import json
import threading
import time

import pytest

from cyletter.app import cli
from cyletter.app.config import AccountConfig, ConfigError, Paths, dumps, load_accounts
from cyletter.app.secrets import MemoryStore
from cyletter.core.imap import ImapClient, ImapCommandError, ImapError
from cyletter.core.oauth import (OAuthError, ReauthRequired, TokenManager, TokenSet,
                               authorize, custom_provider, get_provider,
                               oauthbearer, refresh, xoauth2)
from cyletter.core.oauth.flow import pkce_pair
from cyletter.core.oauth.providers import check_endpoint
from cyletter.core.smtp import SmtpPermanent, SmtpSender
from cyletter.core.store import kdf
from tests.fakeimap import FakeImapServer, make_tls_contexts
from tests.fakeoauth import FakeOAuth
from tests.fakesmtp import FakeSmtpServer
from tests.test_cli import MAIL, ServerThread


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


@pytest.fixture
def oauth():
    srv = FakeOAuth()
    yield srv
    srv.stop()


def provider(srv, **kw):
    return custom_provider(srv.auth_url, srv.token_url, "mail", **kw)


# -- SASL strings --------------------------------------------------------------

def test_xoauth2_string():
    assert xoauth2("ada@x.org", "tok") == b"user=ada@x.org\x01auth=Bearer tok\x01\x01"


def test_oauthbearer_string_and_escaping():
    assert oauthbearer("ada@x.org", "tok", "imap.x.org", 993) == \
        b"n,a=ada@x.org,\x01host=imap.x.org\x01port=993\x01auth=Bearer tok\x01\x01"
    assert b"a=a=2Cb=3Dc," in oauthbearer("a,b=c", "t", "h", 1)


@pytest.mark.parametrize("user,token", [
    ("a\r\nb", "t"), ("a", "t\nAUTH"), ("a", "t\x01x"), ("", "t"), ("a", ""),
    ("a\x00", "t")])
def test_sasl_rejects_injection(user, token):
    with pytest.raises(OAuthError):
        xoauth2(user, token)
    with pytest.raises(OAuthError):
        oauthbearer(user, token, "h", 1)


# -- providers ------------------------------------------------------------------

def test_endpoints_must_be_https_or_loopback():
    check_endpoint("https://accounts.example/token")
    check_endpoint("http://127.0.0.1:9/token")
    for bad in ("http://accounts.example/token", "ftp://x/y", "https:///nohost",
                "javascript:alert(1)", "http://127.0.0.1.evil.example/t", ""):
        with pytest.raises(OAuthError):
            check_endpoint(bad)


def test_builtin_providers():
    g, m = get_provider("google"), get_provider("microsoft")
    g.validate(), m.validate()
    assert g.imap_host == "imap.gmail.com" and g.saves_sent_copy
    assert "offline_access" in m.scope and m.redirect_host == "localhost"
    with pytest.raises(OAuthError):
        get_provider("yahoo")


# -- PKCE and the browser flow -------------------------------------------------

def test_pkce_pair_is_s256():
    v, c = pkce_pair()
    assert 43 <= len(v) <= 128
    assert c == base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()) \
        .rstrip(b"=").decode()
    assert pkce_pair()[0] != v


def test_authorize_full_flow(oauth):
    seen = []
    t = authorize(provider(oauth), "cid", None, login_hint="ada@x.org",
                  open_url=oauth.browser(record=seen), notify=lambda *_: None)
    q = seen[0]
    assert q["response_type"] == "code" and q["client_id"] == "cid"
    assert q["code_challenge_method"] == "S256" and q["login_hint"] == "ada@x.org"
    assert q["redirect_uri"].startswith("http://127.0.0.1:") and \
        q["redirect_uri"].endswith("/callback")
    assert len(q["state"]) >= 32
    assert t.access == "at1" and t.refresh == "rt1"
    assert t.expires_at > time.time() + 3000


def test_authorize_ignores_forged_callbacks_then_accepts_real_one(oauth):
    t = authorize(provider(oauth), "cid", None,
                  open_url=oauth.browser(wrong_state_first=True),
                  notify=lambda *_: None)
    assert t.access == "at1"
    assert not any(f.get("code") == "evil" for _, f in oauth.requests)


def test_authorize_user_denied(oauth):
    with pytest.raises(OAuthError, match="access_denied"):
        authorize(provider(oauth), "cid", None, open_url=oauth.browser(deny=True),
                  notify=lambda *_: None)
    assert oauth.requests == []


def test_authorize_timeout(oauth):
    with pytest.raises(OAuthError, match="timed out"):
        authorize(provider(oauth), "cid", None, open_url=lambda u: None,
                  notify=lambda *_: None, timeout=0.3)


def test_authorize_survives_failing_browser_opener(oauth):
    printed = []
    box = oauth.browser()

    def flaky(url):
        threading.Timer(0.1, box, args=(url,)).start()
        raise RuntimeError("no browser")
    t = authorize(provider(oauth), "cid", None, open_url=flaky, notify=printed.append)
    assert t.access == "at1" and "authorize?" in printed[0]


def test_callback_server_rejects_wrong_host_and_path(oauth):
    seen = []

    def opener(url):
        q = {k: v[0] for k, v in __import__("urllib.parse").parse.parse_qs(
            __import__("urllib.parse").parse.urlsplit(url).query).items()}
        port = int(q["redirect_uri"].split(":")[2].split("/")[0])
        for host, path, code in (("evil.example", "/callback?state=" + q["state"], 404),
                                 ("127.0.0.1:%d" % port, "/other", 404),
                                 ("127.0.0.1:%d" % port, "/callback?state=zzz", 400)):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.putrequest("GET", path, skip_host=True)
            c.putheader("Host", host)
            c.endheaders()
            assert c.getresponse().status == code
            c.close()
        seen.append(True)
        oauth.browser()(url)
    authorize(provider(oauth), "cid", None, open_url=opener, notify=lambda *_: None)
    assert seen


def test_client_secret_is_sent_when_given():
    srv = FakeOAuth(client_secret="shh")
    try:
        t = authorize(provider(srv), "cid", "shh", open_url=srv.browser(),
                      notify=lambda *_: None)
        assert t.access == "at1"
        with pytest.raises(OAuthError, match="invalid_client"):
            refresh(provider(srv), "cid", "wrong", "rt1")
    finally:
        srv.stop()


# -- token endpoint hardening ---------------------------------------------------

def test_refresh_keeps_old_refresh_token_when_not_rotated(oauth):
    t = refresh(provider(oauth), "cid", None, "rt1")
    assert (t.access, t.refresh) == ("at1", "rt1")


def test_refresh_rotation(oauth):
    oauth.rotate = True
    t = refresh(provider(oauth), "cid", None, "rt1")
    assert t.refresh == "rt2"


def test_refresh_revoked_needs_reauth(oauth):
    with pytest.raises(ReauthRequired, match="revoked"):
        refresh(provider(oauth), "cid", None, "gone")


@pytest.mark.parametrize("override,match", [
    ((200, b"not json"), "non-JSON"),
    ((200, b"[1,2]"), "non-JSON"),
    ((200, b"{}"), "no access token"),
    ((200, b'{"access_token":"x","token_type":"mac"}'), "token type"),
    ((200, b'{"access_token":"' + b"a" * (1 << 21) + b'"}'), "too large"),
    ((500, b'{"error":"server_error","error_description":"\\u001b]52;c;AAAA\\u0007boom"}'),
     "server_error"),
    ((302, b"", {"Location": "http://127.0.0.1:1/steal"}), "302"),
])
def test_token_endpoint_hostile_replies(oauth, override, match):
    oauth.override = override
    with pytest.raises(OAuthError, match=match) as ei:
        refresh(provider(oauth), "cid", None, "rt1")
    assert "\x1b" not in str(ei.value) and "\x07" not in str(ei.value)


def test_token_endpoint_unreachable():
    p = custom_provider("http://127.0.0.1:1/a", "http://127.0.0.1:1/t", "mail")
    with pytest.raises(OAuthError, match="unreachable"):
        refresh(p, "cid", None, "rt1")


def test_refresh_rejects_non_https_remote(oauth):
    p = provider(oauth)
    object.__setattr__(p, "token_url", "http://example.org/token")
    with pytest.raises(OAuthError):
        refresh(p, "cid", None, "rt1")


# -- TokenManager --------------------------------------------------------------

def manager(oauth, store, clock=time.time):
    return TokenManager(provider(oauth), "cid", None, store, "oauth:a",
                        clock=clock, hint="Run: cyletter account reauth a")


def test_manager_uses_cached_token_until_near_expiry(oauth):
    store, now = MemoryStore(), [1000.0]
    store.set("oauth:a", TokenSet("cached", "rt1", 5000.0).dumps())
    tm = manager(oauth, store, lambda: now[0])
    assert tm.access_token() == "cached" and oauth.requests == []
    now[0] = 4950.0                               # inside the 60 s skew
    assert tm.access_token() == "at1"
    assert TokenSet.loads(store.get("oauth:a")).access == "at1"
    assert tm.access_token() == "at1" and len(oauth.requests) == 1


def test_manager_force_refresh_and_rotation_is_persisted(oauth):
    oauth.rotate = True
    store = MemoryStore()
    store.set("oauth:a", TokenSet("old", "rt1", time.time() + 3600).dumps())
    tm = manager(oauth, store)
    assert tm.access_token(force=True) == "at1"
    assert TokenSet.loads(store.get("oauth:a")).refresh == "rt2"


def test_manager_errors_name_the_fix(oauth):
    store = MemoryStore()
    tm = manager(oauth, store)
    with pytest.raises(ReauthRequired, match="cyletter account reauth a"):
        tm.access_token()
    store.set("oauth:a", TokenSet("old", "", 1.0).dumps())
    with pytest.raises(ReauthRequired, match="no refresh token"):
        tm.access_token()
    store.set("oauth:a", TokenSet("old", "revoked", 1.0).dumps())
    with pytest.raises(ReauthRequired, match="cyletter account reauth a"):
        tm.access_token()
    store.set("oauth:a", "{garbage")
    with pytest.raises(ReauthRequired, match="unreadable"):
        tm.access_token()


# -- IMAP and SMTP clients ------------------------------------------------------

def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 20))


@pytest.mark.parametrize("mech", ["XOAUTH2", "OAUTHBEARER"])
def test_imap_authenticate_oauth(tmp_path, mech):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        srv = await FakeImapServer(tls=s_ctx, oauth_tokens={"good": "ada"}).start()
        try:
            c = ImapClient("127.0.0.1", srv.port, ssl_context=c_ctx, timeout=5)
            await c.connect()
            with pytest.raises(ImapCommandError, match="invalid token.*401") as ei:
                await c.authenticate_oauth("ada", "stale", mech)
            assert ei.value.status == "NO"
            await c.authenticate_oauth("ada", "good", mech)        # same connection
            assert (await c.list_folders())
            assert srv.oauth_seen[-1][0] == mech
            await c.logout()
        finally:
            await srv.stop()
    run(main())


def test_imap_oauth_requires_capability(tmp_path):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        srv = await FakeImapServer(tls=s_ctx).start()           # no OAuth offered
        try:
            c = ImapClient("127.0.0.1", srv.port, ssl_context=c_ctx, timeout=5)
            await c.connect()
            with pytest.raises(ImapError, match="does not offer"):
                await c.authenticate_oauth("ada", "tok")
            assert not any("AUTHENTICATE" in l for l in srv.log)
        finally:
            await srv.stop()
    run(main())


def test_imap_oauth_refuses_cleartext():
    from cyletter.core.imap import InsecureConnection

    async def main():
        srv = await FakeImapServer(oauth_tokens={"good": "ada"}).start()
        try:
            c = ImapClient("127.0.0.1", srv.port, security="none",
                           allow_insecure=True, timeout=5)
            await c.connect()
            c.allow_insecure = False
            with pytest.raises(InsecureConnection):
                await c.authenticate_oauth("ada", "good")
            assert not any("AUTHENTICATE" in l for l in srv.log)
        finally:
            await srv.stop()
    run(main())


def test_smtp_oauth_success_and_forced_refresh(tmp_path, oauth):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        smtp = await FakeSmtpServer(tls=s_ctx, oauth_tokens={"at1": "ada"}).start()
        calls = []

        def provider_fn(force=False):
            calls.append(force)
            return "at1" if force else "stale"
        sender = SmtpSender("127.0.0.1", smtp.port, security="tls", username="ada",
                            ssl_context=c_ctx, token_provider=provider_fn)
        assert await sender.send("ada@x.org", ["bob@x.org"], b"Subject: x\r\n\r\nhi\r\n") == {}
        assert calls == [False, True]
        assert len(smtp.messages) == 1
        assert smtp.oauth_seen[0][0] == "XOAUTH2"
        await smtp.stop()
    run(main())


def test_smtp_oauth_persistent_rejection_is_permanent(tmp_path):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        smtp = await FakeSmtpServer(tls=s_ctx, oauth_tokens={"x": "ada"}).start()
        sender = SmtpSender("127.0.0.1", smtp.port, security="tls", username="ada",
                            ssl_context=c_ctx, token_provider=lambda force=False: "bad")
        with pytest.raises(SmtpPermanent, match="authentication failed"):
            await sender.send("ada@x.org", ["bob@x.org"], b"Subject: x\r\n\r\nhi\r\n")
        assert smtp.messages == []
        await smtp.stop()
    run(main())


def test_smtp_oauth_needs_server_support(tmp_path):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        smtp = await FakeSmtpServer(tls=s_ctx).start()           # PLAIN/LOGIN only
        sender = SmtpSender("127.0.0.1", smtp.port, security="tls", username="ada",
                            ssl_context=c_ctx, token_provider=lambda force=False: "t")
        with pytest.raises(SmtpPermanent, match="does not offer XOAUTH2"):
            await sender.send("ada@x.org", ["bob@x.org"], b"Subject: x\r\n\r\nhi\r\n")
        await smtp.stop()
    run(main())


# -- config --------------------------------------------------------------------

def test_config_round_trip_and_old_files(tmp_path, oauth):
    acc = AccountConfig("g", "imap.x", "ada@x.org", auth="oauth2",
                        oauth_provider="custom", oauth_client_id="cid",
                        oauth_auth_url=oauth.auth_url, oauth_token_url=oauth.token_url,
                        oauth_scope="mail")
    acc.validate()
    f = tmp_path / "c.toml"
    f.write_text(dumps([acc]))
    assert load_accounts(f) == [acc]
    f.write_text('[[account]]\nname = "o"\nhost = "h"\nusername = "u"\n')
    assert load_accounts(f)[0].auth == "password"


@pytest.mark.parametrize("kw", [
    dict(auth="kerberos"),
    dict(auth="oauth2"),                                         # no provider/client id
    dict(auth="oauth2", oauth_client_id="c", oauth_provider="yahoo"),
    dict(auth="oauth2", oauth_client_id="c", oauth_provider="custom"),
    dict(auth="oauth2", oauth_client_id="c", oauth_provider="google",
         oauth_mechanism="PLAIN"),
    dict(auth="oauth2", oauth_client_id="c", oauth_provider="google",
         security="none", allow_insecure=True),
    dict(auth="oauth2", oauth_client_id="c", oauth_provider="custom",
         oauth_auth_url="http://evil.example/a", oauth_token_url="https://x/t",
         oauth_scope="m"),
])
def test_config_rejects_bad_oauth(kw):
    with pytest.raises(ConfigError):
        AccountConfig("a", "h", "u", **kw).validate()


# -- command line, end to end ---------------------------------------------------

@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("CYLETTER_HOME", str(home))
    monkeypatch.setenv("CYLETTER_PASSPHRASE", "archive-pw")
    monkeypatch.delenv("CYLETTER_CAFILE", raising=False)
    monkeypatch.delenv("CYLETTER_OAUTH_CLIENT_SECRET", raising=False)
    lines = []

    def run_cli(*argv, secrets, opener=None, prompt=None):
        return cli.main(list(argv), paths=Paths.default(), secrets=secrets,
                        out=lines.append, opener=opener,
                        prompt=prompt or (lambda p: ""))
    return run_cli, lines, home


def add_args(server, oauth, port=None):
    return ["account", "add", "work", "--host", "127.0.0.1", "--port",
            str(server.srv.port), "--user", "ada", "--auth", "oauth2",
            "--oauth-provider", "custom", "--oauth-client-id", "cid",
            "--oauth-auth-url", oauth.auth_url, "--oauth-token-url", oauth.token_url,
            "--oauth-scope", "mail", "--email", "ada@x.org",
            "--smtp-host", "127.0.0.1", "--smtp-port", str(server.smtp.port),
            "--smtp-security", "tls"]


def test_cli_oauth_account_sync_send_and_reauth(tmp_path, env, monkeypatch, oauth):
    run_cli, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        server.srv.oauth_tokens = {}
        server.smtp.oauth_tokens = oauth.issued          # tokens the fake issues are valid
        oauth.user = "ada"
        server.deliver("INBOX", MAIL)
        assert run_cli("init", secrets=secrets) == 0
        assert run_cli(*add_args(server, oauth), secrets=secrets,
                       opener=oauth.browser()) == 0
        # tokens in the secret store only
        cfg = (home / "config.toml").read_text()
        assert "at1" not in cfg and "rt1" not in cfg and "cid" in cfg
        assert TokenSet.loads(secrets.get("oauth:work")).refresh == "rt1"
        assert secrets.get("imap:work") is None
        server.srv.oauth_tokens = oauth.issued

        lines.clear()
        assert run_cli("sync", secrets=secrets) == 0
        assert any("INBOX" in l and "+1" in l for l in lines)
        assert server.srv.oauth_seen[0][0] == "XOAUTH2"
        assert len(oauth.requests) == 1                  # cached token reused

        # queue a mail, then expire the token: sync refreshes and still sends
        assert run_cli("compose", "--to", "bob@x.org", "--subject", "s", "-m", "hi",
                       secrets=secrets) == 0
        secrets.set("oauth:work", TokenSet("expired", "rt1", 1.0).dumps())
        lines.clear()
        assert run_cli("sync", secrets=secrets) == 0
        assert any("sent 1 message" in l for l in lines), lines
        assert server.smtp.messages and oauth.requests[-1][0] == "refresh_token"

        # server revokes the refresh token: clear message, nothing leaks
        oauth.refresh_tokens.clear()
        secrets.set("oauth:work", TokenSet("expired", "rt1", 1.0).dumps())
        lines.clear()
        assert run_cli("sync", secrets=secrets) == 1
        assert run_cli("account", "reauth", "work", secrets=secrets,
                       opener=oauth.browser()) == 0
        oauth.refresh_tokens.add("rt1")
        assert run_cli("sync", secrets=secrets) == 0


def test_cli_oauth_retries_once_when_token_rejected(tmp_path, env, monkeypatch, oauth):
    run_cli, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        server.srv.oauth_tokens = oauth.issued
        server.deliver("INBOX", MAIL)
        run_cli("init", secrets=secrets)
        assert run_cli(*add_args(server, oauth), secrets=secrets,
                       opener=oauth.browser()) == 0
        # looks fresh locally but the server no longer knows it
        secrets.set("oauth:work", TokenSet("revoked-early", "rt1",
                                           time.time() + 3000).dumps())
        assert run_cli("sync", secrets=secrets) == 0
        assert oauth.requests[-1][0] == "refresh_token"


def test_cli_failed_signin_saves_nothing(tmp_path, env, oauth):
    run_cli, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        run_cli("init", secrets=secrets)
        assert run_cli(*add_args(server, oauth), secrets=secrets,
                       opener=oauth.browser(deny=True)) == 1
        assert not (home / "config.toml").exists()
        assert secrets.get("oauth:work") is None


def test_cli_provider_defaults(env):
    args = cli.build_parser().parse_args([
        "account", "add", "g", "--user", "ada@gmail.com", "--auth", "oauth2",
        "--oauth-provider", "google", "--oauth-client-id", "cid",
        "--email", "ada@gmail.com"])
    cfg, pw, secret = cli._account_from_args(args, lambda p: "the-secret")
    assert (cfg.host, cfg.port) == ("imap.gmail.com", 993)
    assert (cfg.smtp_host, cfg.smtp_port, cfg.smtp_security) == \
        ("smtp.gmail.com", 587, "starttls")
    assert pw is None and secret == "the-secret"          # Google expects a secret
    assert cfg.oauth().saves_sent_copy


def test_cli_oauth_needs_provider_and_client_id(env):
    run_cli, lines, home = env
    assert run_cli("account", "add", "g", "--user", "u", "--host", "h", "--auth",
                   "oauth2", secrets=MemoryStore()) == 1
