# SPDX-License-Identifier: GPL-3.0-or-later
"""Architecture guard: espedy.core must stay free of GUI imports."""

import ast
from pathlib import Path

FORBIDDEN = {"manatools", "PySide6", "PyQt6", "gi", "curses", "tkinter"}
CORE = Path(__file__).resolve().parent.parent / "espedy" / "core"


def _imported_roots(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            yield node.module.split(".")[0]


def test_core_has_no_gui_imports():
    offenders = {
        str(p.relative_to(CORE)): sorted(set(_imported_roots(p)) & FORBIDDEN)
        for p in CORE.rglob("*.py")
    }
    assert {k: v for k, v in offenders.items() if v} == {}


def test_version():
    import espedy

    assert espedy.__version__
