# SPDX-License-Identifier: GPL-3.0-or-later
"""IMAP to archive synchronisation: pull, user actions, push."""

from . import actions
from .actions import ActionError
from .engine import FolderResult, SyncReport, sync_account, sync_folder
from .push import PushResult, push_ops

__all__ = ["ActionError", "FolderResult", "PushResult", "SyncReport", "actions",
           "push_ops", "sync_account", "sync_folder"]
