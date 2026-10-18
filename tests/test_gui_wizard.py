# SPDX-License-Identifier: GPL-3.0-or-later
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_gui_web import _manatools_path

HERE = Path(__file__).resolve().parent


@pytest.mark.skipif(_manatools_path() is None,
                    reason="python-manatools with YHtmlView not found")
def test_account_wizard_on_web_backend():
    env = dict(os.environ, PYTHONPATH=_manatools_path())
    proc = subprocess.run([sys.executable, str(HERE / "gui_wizard_smoke.py")],
                          env=env, capture_output=True, text=True, timeout=90)
    assert proc.returncode == 0, proc.stdout + proc.stderr
