# SPDX-License-Identifier: GPL-3.0-or-later
"""Help > About, Credits and Manual: the texts, without any toolkit."""

import html
from importlib import resources

import cyletter

NAME = "cyletter"
DESCRIPTION = ("A classic, security-oriented IMAP/SMTP mail client with an "
               "encrypted local archive.")
AUTHORS = "Matteo Pasotti <xquiet@coriolite.com>"
LICENSE = "GPL-3.0-or-later"

# Where Help > Manual reads from. Only the copy shipped in the package for now;
# a remote manual would be fetched over https and shown with remote content
# still blocked, like any mail.
MANUAL = "manual.html"

MANATOOLS = {
    "name": "python-manatools",
    "description": "Framework to build ManaTools applications: the widgets, "
                   "dialogs and the Qt, GTK, ncurses and web back ends cyletter runs on, "
                   "including the sanitising HTML view used for mail and this manual.",
    "authors": "Angelo Naselli, Matteo Pasotti",
    "maintainers": "Angelo Naselli, Neal Gompa",
    "license": "LGPL-2.1-or-later",
    "homepage": "https://github.com/manatools/python-manatools",
}

# Other libraries cyletter is built on: (name, what for).
LIBRARIES = (
    ("SQLCipher and sqlcipher3", "the encrypted archive"),
    ("argon2-cffi", "passphrase key derivation"),
    ("nh3 (ammonia)", "HTML sanitising"),
    ("cryptography", "TLS and key handling helpers"),
    ("keyring", "OS secret storage"),
)


def version() -> str:
    return cyletter.__version__


def credits_text() -> str:
    """Plain text for the Credits dialog (one label per line, no markup)."""
    m = MANATOOLS
    lines = [
        "cyletter's interface is built with %s." % m["name"],
        "",
        m["description"],
        "",
        "Authors: %s" % m["authors"],
        "Maintainers: %s" % m["maintainers"],
        "Licence: %s" % m["license"],
        m["homepage"],
        "",
        "cyletter also relies on:",
    ]
    lines += ["  %s: %s" % lib for lib in LIBRARIES]
    lines += ["", "Thank you to everyone who works on them."]
    return "\n".join(lines)


def credits_html() -> str:
    """The same credits for manatools' AboutDialog (shown in a rich text)."""
    m = MANATOOLS
    libs = "".join("<li>%s: %s</li>" % lib for lib in LIBRARIES)
    return ("<p>Interface: <b>%s</b>, by %s; maintained by %s; %s.<br>%s</p>"
            "<p>%s</p><p>Also built on:</p><ul>%s</ul>" % (
                m["name"], m["authors"], m["maintainers"], m["license"],
                m["homepage"], m["description"], libs))


def about_metadata() -> dict:
    """What manatools' AboutDialog reads from the application object."""
    return {
        "application_name": NAME,
        "version": version(),
        "authors": html.escape(AUTHORS),        # shown as rich text
        "description": "<p>%s</p>" % DESCRIPTION,
        "license": LICENSE,
        "credits": credits_html(),
    }


def manual_html() -> str:
    """The user manual, from the copy shipped with cyletter."""
    text = resources.files("cyletter.app").joinpath(MANUAL).read_text(encoding="utf-8")
    return text.replace("@VERSION@", version())
