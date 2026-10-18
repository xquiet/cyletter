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
    def __init__(self):
        import keyring
        self._kr = keyring

    def get(self, key):
        try:
            return self._kr.get_password(SERVICE, key)
        except Exception as exc:  # keyring raises backend-specific errors
            raise SecretError("keyring unavailable: %s" % exc) from exc

    def set(self, key, value):
        try:
            self._kr.set_password(SERVICE, key, value)
        except Exception as exc:
            raise SecretError("keyring unavailable: %s" % exc) from exc

    def delete(self, key):
        try:
            self._kr.delete_password(SERVICE, key)
        except Exception:
            pass
