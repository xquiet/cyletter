# SPDX-License-Identifier: GPL-3.0-or-later
"""Fake OAuth2 token endpoint on loopback, plus a 'browser' that completes sign-in."""

import base64
import hashlib
import json
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer


class FakeOAuth:
    """Issues access tokens at1, at2, ... and checks PKCE on the code exchange."""

    def __init__(self, client_id="cid", client_secret=None, expires_in=3600):
        self.client_id, self.client_secret = client_id, client_secret
        self.expires_in = expires_in
        self.user = "ada"
        self.requests = []             # (grant_type, fields)
        self.counter = 0
        self.refresh_tokens = {"rt1"}  # refresh tokens the server still honours
        self.rotate = False            # issue a new refresh token on refresh
        self.override = None           # (status, body bytes[, headers]) for the next call
        self.issued = {}               # access token -> user
        self._code = None
        self._challenge = None
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                f = {k: v[0] for k, v in urllib.parse.parse_qs(
                    self.rfile.read(n).decode()).items()}
                status, body, headers = outer.handle(f)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = HTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.token_url = "http://127.0.0.1:%d/token" % self.port
        self.auth_url = "http://127.0.0.1:%d/authorize" % self.port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def new_token(self):
        self.counter += 1
        tok = "at%d" % self.counter
        self.issued[tok] = self.user
        return tok

    def handle(self, f):
        self.requests.append((f.get("grant_type"), f))
        if self.override is not None:
            o, self.override = self.override, None
            return o[0], o[1], (o[2] if len(o) > 2 else {})
        if f.get("client_id") != self.client_id or (
                self.client_secret and f.get("client_secret") != self.client_secret):
            return 401, json.dumps({"error": "invalid_client"}).encode(), {}
        if f.get("grant_type") == "authorization_code":
            verifier = f.get("code_verifier", "")
            digest = base64.urlsafe_b64encode(
                hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            if f.get("code") != self._code or digest != self._challenge:
                return 400, json.dumps({"error": "invalid_grant"}).encode(), {}
            out = {"access_token": self.new_token(), "refresh_token": "rt1",
                   "expires_in": self.expires_in, "token_type": "Bearer"}
        elif f.get("grant_type") == "refresh_token":
            if f.get("refresh_token") not in self.refresh_tokens:
                return 400, json.dumps({"error": "invalid_grant",
                                        "error_description": "revoked"}).encode(), {}
            out = {"access_token": self.new_token(), "expires_in": self.expires_in,
                   "token_type": "Bearer"}
            if self.rotate:
                new = "rt%d" % (len(self.refresh_tokens) + 1)
                self.refresh_tokens = {new}
                out["refresh_token"] = new
        else:
            return 400, json.dumps({"error": "unsupported_grant_type"}).encode(), {}
        return 200, json.dumps(out).encode(), {}

    def browser(self, deny=False, wrong_state_first=False, record=None):
        """An ``open_url`` callable that plays the user approving the sign-in."""
        def open_url(url):
            q = {k: v[0] for k, v in urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query).items()}
            if record is not None:
                record.append(q)
            self._code = "code-%d" % (len(self.requests) + 1)
            self._challenge = q["code_challenge"]
            redirect = q["redirect_uri"]
            base = redirect.replace("localhost", "127.0.0.1")
            if wrong_state_first:
                try:
                    urllib.request.urlopen(base + "?code=evil&state=nope")
                except Exception:
                    pass
            if deny:
                params = {"error": "access_denied", "state": q["state"]}
            else:
                params = {"code": self._code, "state": q["state"]}
            urllib.request.urlopen(base + "?" + urllib.parse.urlencode(params)).read()
        return open_url
