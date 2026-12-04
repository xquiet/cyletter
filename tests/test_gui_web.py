# SPDX-License-Identifier: GPL-3.0-or-later
import os
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def _manatools_path():
    cands = [os.environ.get("CYLETTER_MANATOOLS_PATH"),
             str(Path.home() / "Workspace/python-manatools")]
    for c in cands:
        if c and (Path(c) / "manatools/aui/yui_html.py").exists():
            return c
    return None


@pytest.mark.skipif(_manatools_path() is None,
                    reason="python-manatools with YHtmlView not found "
                           "(set CYLETTER_MANATOOLS_PATH)")
def test_main_window_on_web_backend():
    env = dict(os.environ, PYTHONPATH=_manatools_path())
    proc = subprocess.run([sys.executable, str(HERE / "gui_web_smoke.py")],
                          env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.skipif(_manatools_path() is None,
                    reason="python-manatools with YHtmlView not found "
                           "(set CYLETTER_MANATOOLS_PATH)")
def test_passphrase_prompt_is_a_modal_in_the_page():
    env = dict(os.environ, PYTHONPATH=_manatools_path())
    proc = subprocess.run([sys.executable, str(HERE / "gui_passphrase_smoke.py")],
                          env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
