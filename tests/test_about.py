# SPDX-License-Identifier: GPL-3.0-or-later
"""Help menu texts: manual, credits, About metadata."""

import re

import cyletter
from cyletter.app import about


def test_manual_ships_and_is_self_contained():
    html = about.manual_html()
    assert "<h1>cyletter manual</h1>" in html
    assert "Version %s." % cyletter.__version__ in html and "@VERSION@" not in html
    # nothing to fetch, nothing to run: it is shown like a mail
    assert not re.search(r"<(script|img|iframe|link|style|object)\b", html, re.I)
    assert not re.search(r"\b(src|href)\s*=", html, re.I)


def test_manual_names_real_menu_items():
    html = about.manual_html()
    for label in ("File &gt; Sync now", "File &gt; Sync report", "File &gt; Preferences...",
                  "File &gt; Open log folder", "File &gt; Accounts...",
                  "Message &gt; Search all mail...", "Message &gt; Move to...",
                  "Always for this sender", "Remove attachment...", "Compose &gt; Outbox...", "Load 25 older messages",
                  "Load remote content", "Plain text", "Guess servers"):
        assert label in html, label


def test_credits_name_manatools():
    text = about.credits_text()
    assert "python-manatools" in text and "Angelo Naselli" in text
    assert "LGPL-2.1-or-later" in text
    assert "<" not in text                     # plain labels, no markup
    assert "python-manatools" in about.credits_html()


def test_about_metadata():
    meta = about.about_metadata()
    assert meta["application_name"] == "cyletter"
    assert meta["version"] == cyletter.__version__
    assert meta["license"] == "GPL-3.0-or-later"
    assert meta["authors"] == "Matteo Pasotti &lt;xquiet@coriolite.com&gt;"
    assert set(meta) == {"application_name", "version", "authors", "description",
                         "license", "credits"}
