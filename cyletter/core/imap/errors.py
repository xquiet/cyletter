# SPDX-License-Identifier: GPL-3.0-or-later
"""IMAP exception hierarchy."""


class ImapError(Exception):
    pass


class ProtocolError(ImapError):
    """The server sent something malformed, oversized or out of sequence."""


class ImapCommandError(ImapError):
    def __init__(self, status, text, code=None):
        super().__init__("%s %s" % (status, text))
        self.status, self.text, self.code = status, text, code


class InsecureConnection(ImapError):
    """Credentials refused because the connection is not encrypted."""
