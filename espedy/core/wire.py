# SPDX-License-Identifier: GPL-3.0-or-later
"""Protocol trace: IMAP and SMTP lines on the "espedy.wire" logger at DEBUG.

Off unless the app turns that logger on (ESPEDY_IMAP_TRACE). Redaction happens
here, at the source: callers pass credentials only as "***", literals and
message data as their size, and every line loses its mail addresses.
"""

import logging
import re

log = logging.getLogger("espedy.wire")

MAX_SHOWN = 2000
_ADDRESS = re.compile(r"[\w.!#$%&'*+/=?^`{|}~-]+@[\w-]+(?:\.[\w-]+)*")


def tracing() -> bool:
    return log.isEnabledFor(logging.DEBUG)


def trace(host, direction, text):
    """Log one line; *direction* is "C" (sent) or "S" (received)."""
    text = _ADDRESS.sub("(address)", text)
    if len(text) > MAX_SHOWN:
        text = text[:MAX_SHOWN] + "... (%d chars)" % len(text)
    log.debug("%s %s: %s", host, direction, text)
