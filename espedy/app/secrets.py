# SPDX-License-Identifier: GPL-3.0-or-later
"""Secret storage. Production uses the OS keyring; tests use MemoryStore."""

SERVICE = "espedy"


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

    def get(self, key):
        error, answered = None, False
        for backend in self._backends:
            try:
                value = backend.get_password(SERVICE, key)
            except Exception as exc:  # keyring raises backend-specific errors
                error = exc
                continue
            if value is not None:
                return value
            answered = True
        if not answered and error is not None:
            raise SecretError("keyring unavailable: %s" % error) from error
        return None

    def set(self, key, value):
        error = None
        for backend in self._backends:
            try:
                backend.set_password(SERVICE, key, value)
                return
            except Exception as exc:
                error = exc
        raise SecretError("keyring unavailable: %s" % error) from error

    def delete(self, key):
        for backend in self._backends:
            try:
                backend.delete_password(SERVICE, key)
            except Exception:
                pass
