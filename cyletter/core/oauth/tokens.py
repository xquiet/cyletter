# SPDX-License-Identifier: GPL-3.0-or-later
"""Token set storage and refresh. Tokens live in the secret store, never in config."""

import json
import threading
import time
from dataclasses import dataclass

from .errors import OAuthError, ReauthRequired
from . import flow

SKEW = 60          # refresh this many seconds before expiry


@dataclass
class TokenSet:
    access: str
    refresh: str = ""
    expires_at: float = 0.0

    def dumps(self):
        return json.dumps({"access": self.access, "refresh": self.refresh,
                           "expires_at": self.expires_at})

    @classmethod
    def loads(cls, text):
        try:
            d = json.loads(text)
            return cls(str(d["access"]), str(d.get("refresh", "")),
                       float(d.get("expires_at", 0)))
        except (ValueError, KeyError, TypeError):
            raise ReauthRequired("stored tokens are unreadable") from None


class TokenManager:
    """Hands out a valid access token, refreshing it when needed.

    ``access_token`` blocks on the network, so async callers run it in a thread.
    """

    def __init__(self, provider, client_id, client_secret, store, key, *,
                 ssl_context=None, clock=time.time, hint=""):
        self.provider, self.client_id = provider, client_id
        self.client_secret, self.store, self.key = client_secret, store, key
        self._ctx, self._clock = ssl_context, clock
        self._lock = threading.Lock()
        self.reauth_hint = hint

    def save(self, tokens: TokenSet):
        self.store.set(self.key, tokens.dumps())

    def access_token(self, force=False) -> str:
        with self._lock:
            raw = self.store.get(self.key)
            if raw is None:
                raise ReauthRequired("not signed in. %s" % self.reauth_hint)
            tokens = TokenSet.loads(raw)
            fresh = tokens.access and tokens.expires_at - self._clock() > SKEW
            if fresh and not force:
                return tokens.access
            if not tokens.refresh:
                raise ReauthRequired("access token expired and no refresh token. %s"
                                     % self.reauth_hint)
            try:
                new = flow.refresh(self.provider, self.client_id, self.client_secret,
                                   tokens.refresh, ssl_context=self._ctx,
                                   clock=self._clock)
            except ReauthRequired as exc:
                raise ReauthRequired("%s. %s" % (exc, self.reauth_hint)) from None
            self.save(new)
            return new.access
