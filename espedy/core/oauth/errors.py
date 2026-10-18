# SPDX-License-Identifier: GPL-3.0-or-later


class OAuthError(Exception):
    pass


class ReauthRequired(OAuthError):
    """The refresh token is gone or refused: the user must sign in again."""
