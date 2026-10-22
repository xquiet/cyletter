# SPDX-License-Identifier: GPL-3.0-or-later
"""SMTP submission and outbox delivery."""

from .client import (InsecureSmtp, SmtpError, SmtpPermanent, SmtpSender,
                     SmtpTemporary)
from .outbox import OutboxResult, append_sent_copies, describe_wait, send_outbox

__all__ = ["InsecureSmtp", "OutboxResult", "SmtpError", "SmtpPermanent",
           "SmtpSender", "SmtpTemporary", "append_sent_copies", "describe_wait",
           "send_outbox"]
