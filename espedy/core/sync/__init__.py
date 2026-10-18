# SPDX-License-Identifier: GPL-3.0-or-later
"""IMAP to archive synchronisation (download direction)."""

from .engine import FolderResult, sync_account, sync_folder

__all__ = ["FolderResult", "sync_account", "sync_folder"]
