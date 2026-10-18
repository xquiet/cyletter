# SPDX-License-Identifier: GPL-3.0-or-later
"""SASL initial responses carrying a bearer token."""

from .errors import OAuthError

# What the client sends when the server answers a failed attempt with an error
# challenge: it must be acknowledged before the server gives its final NO.
ABORT = {"XOAUTH2": b"", "OAUTHBEARER": b"\x01"}


def _clean(value, what):
    if not value or any(c in value for c in "\r\n\x00\x01"):
        raise OAuthError("invalid %s for SASL" % what)
    return value


def xoauth2(user, token) -> bytes:
    return ("user=%s\x01auth=Bearer %s\x01\x01" % (
        _clean(user, "user"), _clean(token, "token"))).encode()


def oauthbearer(user, token, host, port) -> bytes:
    """RFC 7628 GS2 header + key/value pairs."""
    authzid = _clean(user, "user").replace("=", "=3D").replace(",", "=2C")
    return ("n,a=%s,\x01host=%s\x01port=%d\x01auth=Bearer %s\x01\x01" % (
        authzid, _clean(host, "host"), int(port), _clean(token, "token"))).encode()


def initial_response(mechanism, user, token, host, port):
    if mechanism == "XOAUTH2":
        return xoauth2(user, token)
    if mechanism == "OAUTHBEARER":
        return oauthbearer(user, token, host, port)
    raise OAuthError("unsupported mechanism %r" % mechanism)
