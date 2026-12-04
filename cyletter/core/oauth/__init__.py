# SPDX-License-Identifier: GPL-3.0-or-later
"""OAuth2 for mail servers that refuse passwords (Gmail, Microsoft 365).

Authorization code flow with PKCE and a loopback redirect (RFC 7636, RFC 8252),
XOAUTH2 / OAUTHBEARER SASL strings, refreshable token storage. Provider quirks
live in ``providers``; the IMAP and SMTP clients only see a token callable.
"""

from .errors import OAuthError, ReauthRequired
from .flow import authorize, refresh
from .providers import PROVIDERS, Provider, custom_provider, get_provider
from .sasl import oauthbearer, xoauth2
from .tokens import TokenManager, TokenSet

__all__ = ["OAuthError", "PROVIDERS", "Provider", "ReauthRequired",
           "TokenManager", "TokenSet", "authorize", "custom_provider",
           "get_provider", "oauthbearer", "refresh", "xoauth2"]
