# SPDX-License-Identifier: GPL-3.0-or-later
"""Authorization code flow with PKCE and a loopback redirect, plus token refresh."""

import base64
import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from cyletter.core.textsafe import strip_controls

from .errors import OAuthError, ReauthRequired
from .providers import check_endpoint
from .tokens import TokenSet

log = logging.getLogger(__name__)

MAX_RESPONSE = 1 << 20
HTTP_TIMEOUT = 20.0

_PAGE = (b"<!doctype html><meta charset=utf-8><title>cyletter</title>"
         b"<p>%s. You can close this window and return to cyletter.</p>")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def pkce_pair():
    verifier = secrets.token_urlsafe(64)               # 86 chars, within 43..128
    return verifier, _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _post(url, fields, ssl_context):
    """POST a form to the token endpoint; return the decoded JSON object."""
    check_endpoint(url, "token")
    handlers = [_NoRedirect()]
    if ssl_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(
        url, urllib.parse.urlencode(fields).encode("ascii"),
        {"Content-Type": "application/x-www-form-urlencoded",
         "Accept": "application/json"})
    try:
        with opener.open(req, timeout=HTTP_TIMEOUT) as resp:
            body, status = resp.read(MAX_RESPONSE + 1), resp.status
    except urllib.error.HTTPError as exc:
        body, status = exc.read(MAX_RESPONSE + 1), exc.code
    except (urllib.error.URLError, OSError) as exc:
        raise OAuthError("token endpoint unreachable: %s" % strip_controls(exc)) from exc
    if len(body) > MAX_RESPONSE:
        raise OAuthError("token endpoint response too large")
    try:
        data = json.loads(body)
        if not isinstance(data, dict):
            raise ValueError
    except ValueError:
        raise OAuthError("token endpoint answered %d with a non-JSON body" % status) \
            from None
    if status != 200 or "error" in data:
        code = strip_controls(str(data.get("error", status)))[:60]
        desc = strip_controls(str(data.get("error_description", "")))[:200]
        msg = "%s %s" % (code, desc) if desc else code
        if code in ("invalid_grant", "invalid_token", "unauthorized_client"):
            raise ReauthRequired("sign-in is no longer valid (%s)" % msg)
        raise OAuthError("token endpoint refused the request: %s" % msg)
    return data


def _tokens_from(data, old_refresh, clock):
    access = data.get("access_token")
    if not isinstance(access, str) or not access:
        raise OAuthError("token endpoint returned no access token")
    if str(data.get("token_type", "Bearer")).lower() != "bearer":
        raise OAuthError("unsupported token type %r" % data.get("token_type"))
    try:
        lifetime = float(data.get("expires_in", 3600))
    except (TypeError, ValueError):
        lifetime = 3600.0
    refresh_tok = data.get("refresh_token")
    if not isinstance(refresh_tok, str) or not refresh_tok:
        refresh_tok = old_refresh
    return TokenSet(access, refresh_tok, clock() + max(lifetime, 0.0))


def refresh(provider, client_id, client_secret, refresh_token, *,
            ssl_context=None, clock=time.time) -> TokenSet:
    fields = {"grant_type": "refresh_token", "refresh_token": refresh_token,
              "client_id": client_id}
    if client_secret:
        fields["client_secret"] = client_secret
    try:
        tokens = _tokens_from(_post(provider.token_url, fields, ssl_context),
                              refresh_token, clock)
    except OAuthError as exc:
        log.warning("%s: token refresh failed: %s", provider.name, exc)
        raise
    log.info("%s: access token refreshed", provider.name)
    return tokens


class _Callback:
    def __init__(self, state):
        self.state = state
        self.params = None
        self.done = threading.Event()


def _handler_for(cb: _Callback, port):
    allowed_hosts = {"127.0.0.1:%d" % port, "localhost:%d" % port,
                     "[::1]:%d" % port}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, code, text):
            body = _PAGE % text.encode("ascii")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            if url.path != "/callback" or self.headers.get("Host") not in allowed_hosts:
                return self._reply(404, "Not found")
            q = urllib.parse.parse_qs(url.query)
            got = (q.get("state") or [""])[0]
            if not hmac.compare_digest(got.encode(), cb.state.encode()):
                return self._reply(400, "Unexpected request ignored")
            if cb.done.is_set():
                return self._reply(400, "Already completed")
            cb.params = {k: v[0] for k, v in q.items()}
            self._reply(200, "Signed in" if "code" in q else "Sign-in failed")
            cb.done.set()

    return Handler


def authorize(provider, client_id, client_secret, *, login_hint="", open_url,
              notify=print, timeout=300.0, ssl_context=None,
              clock=time.time, cancel=None) -> TokenSet:
    """Run the browser sign-in and return fresh tokens.

    ``open_url(url)`` shows the URL to the user (normally the system browser);
    the URL is also passed to ``notify`` for headless use. Setting the
    ``cancel`` event abandons the wait.
    """
    provider.validate()
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(32)
    cb = _Callback(state)
    server = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)   # port picked first
    port = server.server_address[1]
    server.RequestHandlerClass = _handler_for(cb, port)
    server.handle_error = _handler_error      # not a traceback on stderr
    redirect = "http://%s:%d/callback" % (provider.redirect_host, port)
    params = [("response_type", "code"), ("client_id", client_id),
              ("redirect_uri", redirect), ("scope", provider.scope),
              ("state", state), ("code_challenge", challenge),
              ("code_challenge_method", "S256")]
    if login_hint:
        params.append(("login_hint", login_hint))
    params += list(provider.extra_auth)
    url = provider.auth_url + ("&" if "?" in provider.auth_url else "?") \
        + urllib.parse.urlencode(params)
    server.timeout = 0.2
    thread = threading.Thread(target=_serve, args=(server, cb), daemon=True,
                              name="oauth-loopback")
    thread.start()
    log.info("%s: browser sign-in started, loopback port %d", provider.name, port)
    try:
        notify("Open this address to sign in:\n  %s" % url)
        try:
            open_url(url)
        except Exception as exc:        # the printed URL is the fallback
            log.warning("cannot open the browser: %s", exc)
        deadline = time.monotonic() + timeout
        while not cb.done.wait(0.1):
            if cancel is not None and cancel.is_set():
                log.info("%s: browser sign-in cancelled", provider.name)
                raise OAuthError("sign-in cancelled")
            if time.monotonic() >= deadline:
                log.warning("%s: browser sign-in timed out", provider.name)
                raise OAuthError("sign-in timed out")
    finally:
        cb.done.set()
        thread.join(2)
        server.server_close()
    p = cb.params or {}
    if "error" in p:
        exc = OAuthError("sign-in refused: %s" % strip_controls(
            p["error"] + " " + p.get("error_description", ""))[:200])
        log.warning("%s: %s", provider.name, exc)
        raise exc
    code = p.get("code")
    if not code:
        log.warning("%s: sign-in returned no code", provider.name)
        raise OAuthError("sign-in returned no code")
    fields = {"grant_type": "authorization_code", "code": code,
              "redirect_uri": redirect, "client_id": client_id,
              "code_verifier": verifier}
    if client_secret:
        fields["client_secret"] = client_secret
    try:
        tokens = _tokens_from(_post(provider.token_url, fields, ssl_context), "", clock)
    except OAuthError as exc:
        log.warning("%s: code exchange failed: %s", provider.name, exc)
        raise
    log.info("%s: browser sign-in finished", provider.name)
    return tokens


def _serve(server, cb):
    while not cb.done.is_set():
        server.handle_request()


def _handler_error(_request, _client_address):
    log.exception("error in the sign-in callback handler")
