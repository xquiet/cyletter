# SPDX-License-Identifier: GPL-3.0-or-later
"""Make untrusted text safe to print or put in a label."""

import re

# C0 controls except tab/newline, DEL, C1 controls, bidi overrides/isolates and
# line/paragraph separators: none of them belong in a one-line display string.
_CONTROLS = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f‪-‮⁦-⁩  ﻿]")


def strip_controls(text: str) -> str:
    """Remove terminal escapes, control codes and bidi overrides.

    ESC is a C0 control, so ANSI/OSC sequences lose their introducer and are
    printed as inert text instead of moving the cursor, retitling the window
    or writing to the clipboard (OSC 52).
    """
    return _CONTROLS.sub("", str(text))


# Quotes, braces and backquotes are legal in a local part but rare; leaving
# them out keeps repr() and JSON punctuation around an address intact.
_ADDRESS = re.compile(r"[\w.!#$%&*+/=?^~-]+@[\w-]+(?:\.[\w-]+)*")


def mask_addresses(text) -> str:
    """Replace mail addresses with "(address)": for the log, where server
    replies (refused recipients, for one) must not carry them."""
    return _ADDRESS.sub("(address)", str(text))


def safe_label(text: str, limit: int = 300) -> str:
    """Text for a GUI label: controls removed, no markup characters, bounded.

    Toolkits such as Qt guess rich text from '<' in a label, which would let a
    hostile subject or file name restyle the interface.
    """
    text = strip_controls(text).replace("<", "‹").replace(">", "›")
    return text if len(text) <= limit else text[:limit - 1] + "…"


def menu_label(text: str, limit: int = 300) -> str:
    """Text for a menu entry: safe_label, plus '&' doubled.

    Menus take '&' as a mnemonic marker; a folder name such as "R&D" would
    otherwise lose its '&' and gain a keyboard shortcut chosen by the server.
    """
    return safe_label(text, limit).replace("&", "&&")
