# SPDX-License-Identifier: GPL-3.0-or-later
"""Architecture guard: cyletter.core must stay free of GUI imports."""

import ast
from pathlib import Path

FORBIDDEN = {"manatools", "PySide6", "PyQt6", "gi", "curses", "tkinter"}
CORE = Path(__file__).resolve().parent.parent / "cyletter" / "core"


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
    import cyletter

    assert cyletter.__version__


# Only cyletter.app configures logging; core just asks for its logger.
LOG_CONFIG = {"basicConfig", "addHandler", "removeHandler", "setLevel",
              "dictConfig", "fileConfig", "disable", "captureWarnings"}


def _logging_config_calls(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in LOG_CONFIG:
            yield "%d:%s" % (node.lineno, node.attr)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] + [getattr(node, "module", None) or ""]
            if any(n.startswith("logging.") for n in names):
                yield "%d:import" % node.lineno


def test_core_never_configures_logging():
    offenders = {str(p.relative_to(CORE)): list(_logging_config_calls(p))
                 for p in CORE.rglob("*.py")}
    assert {k: v for k, v in offenders.items() if v} == {}


# Factory methods that some manatools backends lack (the curses factory has
# no createPasswordField); the GUI uses the portable form instead.
NOT_PORTABLE = {"createPasswordField": "createInputField(..., password_mode=True)"}


def test_gui_uses_only_portable_factory_calls():
    app = CORE.parent / "app"
    for path in sorted(app.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(), str(path))):
            if isinstance(node, ast.Attribute) and node.attr in NOT_PORTABLE:
                raise AssertionError("%s:%d: %s, use %s" % (
                    path.name, node.lineno, node.attr, NOT_PORTABLE[node.attr]))
