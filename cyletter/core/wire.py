# SPDX-License-Identifier: GPL-3.0-or-later
"""Protocol trace: IMAP and SMTP lines on the "cyletter.wire" logger at DEBUG.

Off unless the app turns that logger on (CYLETTER_IMAP_TRACE). Redaction happens
here, at the source: callers pass credentials only as "***", literals and
message data as their size, and every line loses its mail addresses.
"""

import logging

from cyletter.core.textsafe import mask_addresses

log = logging.getLogger("cyletter.wire")

MAX_SHOWN = 2000


def tracing() -> bool:
    return log.isEnabledFor(logging.DEBUG)


def trace(host, direction, text):
    """Log one line; *direction* is "C" (sent) or "S" (received)."""
    text = mask_addresses(text)
    if len(text) > MAX_SHOWN:
        text = text[:MAX_SHOWN] + "... (%d chars)" % len(text)
    log.debug("%s %s: %s", host, direction, text)
