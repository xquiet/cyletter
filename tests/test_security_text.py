# SPDX-License-Identifier: GPL-3.0-or-later
import pytest

from cyletter.core.textsafe import menu_label, safe_label, strip_controls
from cyletter.core.urls import describe_link


@pytest.mark.parametrize("text,expected", [
    ("plain text", "plain text"),
    ("a\x1b[2Jb", "a[2Jb"),                              # ANSI clear screen
    ("x\x1b]0;pwned\x07y", "x]0;pwnedy"),                 # OSC retitle
    ("x\x1b]52;c;ZXZpbA==\x07y", "x]52;c;ZXZpbA==y"),     # OSC 52 clipboard
    ("a\x9b31mb", "a31mb"),                               # C1 CSI
    ("tab\tkept\nnewline kept", "tab\tkept\nnewline kept"),
    ("evil‮gnp.exe", "evilgnp.exe"),                 # right-to-left override
    ("a b c", "abc"),
    ("nul\x00byte\x7f", "nulbyte"),
])
def test_strip_controls(text, expected):
    assert strip_controls(text) == expected


def test_safe_label_blocks_markup_and_bounds_length():
    out = safe_label('<b>Boss</b> <img src="file:///etc/passwd">' + "x" * 1000)
    assert "<" not in out and ">" not in out and len(out) <= 300


def test_menu_label_keeps_ampersands_literal():
    # server folder names land in the Move to / Copy to context menu
    out = menu_label("R&D <b>x</b>\x1b[31m&&\u202e")
    assert out == "R&&D ‹b›x‹/b›[31m&&&&"
    assert "<" not in out and "\x1b" not in out and "\u202e" not in out


@pytest.mark.parametrize("url,openable,warn", [
    ("https://example.org/path?q=1", True, None),
    ("http://example.org:8080/", True, "unusual port"),
    ("https://paypal.com@evil.example/login", True, "user name"),
    ("https://exаmple.org/", True, "non-ASCII"),                # Cyrillic 'а'
    ("https://xn--exmple-cua.org/", True, "international"),
    ("http://192.168.1.1/admin", True, "bare IP"),
    ("https://[::1]/", True, "bare IP"),
    ("mailto:a@b.org", True, None),
    ("javascript:alert(1)", False, "unsupported"),
    ("data:text/html,<script>", False, "unsupported"),
    ("file:///etc/passwd", False, "unsupported"),
    ("//evil.example/x", False, "unsupported"),
    ("ftp://example.org/", False, "unsupported"),
    ("https:///nohost", False, "no host"),
    # a browser reads "\" as "/" and opens evil.example, not bank.example
    ("https://evil.example\\@bank.example/login", False, "backslash"),
    ("https://evil.example\\.bank.example/", False, "backslash"),
    ("https:\\\\evil.example/", False, "no host"),
    ("https://example.org/a\\b?c=\\d", True, None),       # harmless in the path
    # a browser decodes %2e to "." and opens another host than the one shown
    ("https://bank.example%2eevil.example/", False, "not allowed"),
    ("https://bank.example'x/", False, "not allowed"),
    ("https://a_b.example.org./x", True, None),
    ("https://exa​mple.org/", True, "hidden"),
    ("java\tscript:alert(1)", False, "unsupported"),
    ("", False, "unsupported"),
])
def test_describe_link(url, openable, warn):
    info = describe_link(url)
    assert info.openable is openable
    if warn:
        assert any(warn in w for w in info.warnings), info.warnings
    else:
        assert info.warnings == []
    assert "<" not in info.shown and "\x1b" not in info.shown


def test_hidden_characters_are_removed_from_the_opened_url():
    info = describe_link("https://exa​mple.org/\x00a b")
    assert "​" not in info.url and "\x00" not in info.url and " " not in info.url


def test_archive_files_are_private_from_creation(tmp_path, monkeypatch):
    import os
    import stat
    from cyletter.core.store import Archive, kdf
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))
    old = os.umask(0o022)                      # a permissive umask must not matter
    try:
        with Archive.create(tmp_path / "p.cyletter", "pw") as a:
            acc = a.add_account("x", "local")
            a.add_message(a.add_folder(acc, "F"), b"Subject: s\r\n\r\nb")
            for p in tmp_path.iterdir():       # main file plus -wal/-shm while open
                assert stat.S_IMODE(p.stat().st_mode) == 0o600, p.name
    finally:
        os.umask(old)


def test_search_input_cannot_inject_sql(tmp_path, monkeypatch):
    from cyletter.core.store import Archive, kdf
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))
    with Archive.create(tmp_path / "s.cyletter", "pw") as a:
        acc = a.add_account("x", "local")
        f = a.add_folder(acc, "F")
        mid = a.add_message(f, b"Subject: 100% real_deal\r\n\r\nbody text")
        for hostile in ("'; DROP TABLE message; --", '" OR 1=1 --', "%", "_", "\\",
                        "\x00", "a" * 100000, "' UNION SELECT raw FROM message --",
                        'NEAR(a b)', "*", "AND OR NOT"):
            assert a.search(hostile) in ([], [mid]) or hostile in ("%", "_")
        assert a.search("a" * 100000) == []       # bounded, no "pattern too complex"
        assert a.search("   ") == []
        assert a.search("100% real_deal") == [mid]
        assert a.search("%") == [mid]            # literal percent matches, not a wildcard
        assert a.search("real%deal") == []       # wildcard characters are escaped
        mid2 = a.add_message(f, b"Subject: back\\slash\r\n\r\nx")
        assert a.search("back\\slash") == [mid2]  # backslash is literal too
        assert a.list_messages(f)                # table still there


def test_no_sql_built_from_variables():
    """Every execute() takes constant SQL; only allow-listed spots format strings."""
    import ast
    from pathlib import Path
    allowed = {"create", "open", "change_passphrase",        # PRAGMA key: hex only
               "_upgrade",                                   # PRAGMA user_version: int
               "outbox_items", "pending_ops"}                # fixed fragments joined
    src = Path(__file__).resolve().parent.parent / "cyletter/core/store/archive.py"
    tree = ast.parse(src.read_text())
    offenders = []
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef) or fn.name in allowed:
            continue
        for node in ast.walk(fn):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("execute", "executemany", "executescript")
                    and node.args):
                arg = node.args[0]
                if isinstance(arg, (ast.JoinedStr, ast.BinOp)) and not all(
                        isinstance(n, (ast.Constant, ast.BinOp, ast.operator))
                        for n in ast.walk(arg)):
                    offenders.append((fn.name, node.lineno))
    assert offenders == []
