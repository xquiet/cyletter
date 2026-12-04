# SPDX-License-Identifier: GPL-3.0-or-later
"""Secret storage. Production uses the OS keyring; tests use MemoryStore."""

import logging

log = logging.getLogger(__name__)

SERVICE = "cyletter"


class SecretError(Exception):
    pass


class MemoryStore:
    def __init__(self):
        self._d = {}

    def get(self, key):
        return self._d.get(key)

    def set(self, key, value):
        self._d[key] = value

    def delete(self, key):
        self._d.pop(key, None)


class KeyringStore:
    """The OS keyring, walked backend by backend.

    keyring's ChainerBackend gives up at the first backend that raises. On
    Plasma 6 the legacy KWallet4 backend always does (kwalletd6 owns the
    org.kde.kwalletd bus name but not /modules/kwalletd), so looking up a
    missing key failed even with working backends ahead of it. Here a broken
    backend is skipped; the keyring is unavailable only when all of them fail.
    """

    def __init__(self, keyring=None):
        if keyring is None:
            import keyring as keyring_module
            keyring = keyring_module.get_keyring()
        self._backends = list(getattr(keyring, "backends", None) or [keyring])
        self._skipped = set()
        log.info("keyring backends: %s", ", ".join(_name(b) for b in self._backends))

    def get(self, key):
        error, answered = None, False
        for backend in self._backends:
            try:
                value = backend.get_password(SERVICE, key)
            except Exception as exc:  # keyring raises backend-specific errors
                self._skip(backend, exc)
                error = exc
                continue
            if value is not None:
                return value
            answered = True
        if not answered and error is not None:
            log.error("no keyring backend answered: %s", error)
            raise SecretError("keyring unavailable: %s" % error) from error
        return None

    def set(self, key, value):
        error = None
        for backend in self._backends:
            try:
                backend.set_password(SERVICE, key, value)
                return
            except Exception as exc:
                self._skip(backend, exc)
                error = exc
        log.error("no keyring backend could store a secret: %s", error)
        raise SecretError("keyring unavailable: %s" % error) from error

    def delete(self, key):
        for backend in self._backends:
            try:
                backend.delete_password(SERVICE, key)
            except Exception:
                pass

    def _skip(self, backend, exc):
        """Warn once per backend; the key name and value are never logged."""
        if id(backend) not in self._skipped:
            self._skipped.add(id(backend))
            log.warning("keyring backend %s skipped: %s: %s", _name(backend),
                        type(exc).__name__, exc)


def _name(backend):
    return "%s.%s" % (type(backend).__module__, type(backend).__name__)


class RedactingStore:
    """Wraps a store so that every secret read or written is registered for
    redaction in the log. OAuth token sets register both tokens."""

    def __init__(self, inner):
        self.inner = inner

    def get(self, key):
        value = self.inner.get(key)
        _register(key, value)
        return value

    def set(self, key, value):
        _register(key, value)
        self.inner.set(key, value)

    def delete(self, key):
        self.inner.delete(key)


def _register(key, value):
    from .logsetup import register_secret
    if value is None:
        return
    if key.startswith("oauth:"):
        from cyletter.core.oauth import ReauthRequired, TokenSet
        try:
            tokens = TokenSet.loads(value)
        except ReauthRequired:
            return
        register_secret(tokens.access)
        register_secret(tokens.refresh)
    else:
        register_secret(value)
