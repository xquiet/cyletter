# SPDX-License-Identifier: GPL-3.0-or-later
"""One-line description of a TLS session, for the log."""


def _name(rdns):
    """'CN=imap.example.org, O=Example' from getpeercert()'s nested tuples."""
    return ", ".join("%s=%s" % (k, v) for rdn in rdns or () for k, v in rdn) or "?"


def describe_tls(ssl_object) -> str:
    """Protocol, cipher and (when verified) the certificate's subject, issuer
    and expiry. getpeercert() is empty when verification is off."""
    if ssl_object is None:
        return "no TLS"
    cipher = ssl_object.cipher()
    text = "%s %s" % (ssl_object.version(), cipher[0] if cipher else "?")
    cert = ssl_object.getpeercert()
    if cert:
        text += ", certificate %s issued by %s, expires %s" % (
            _name(cert.get("subject")), _name(cert.get("issuer")),
            cert.get("notAfter", "?"))
    else:
        text += ", certificate not verified"
    return text
