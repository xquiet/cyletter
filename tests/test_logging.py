# SPDX-License-Identifier: GPL-3.0-or-later
"""Profile log: file permissions, rotation, escaping, redaction, exception hooks."""

import asyncio
import gc
import logging
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from espedy.app import cli, logsetup
from espedy.app.config import Paths
from espedy.app.logsetup import register_secret, run_async, setup_logging
from espedy.app.secrets import MemoryStore
from espedy.app.viewmodel import EventGuard, SyncRunner
from espedy.core.store import kdf

REPO = Path(__file__).resolve().parent.parent
RECORD = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d "
                    r"(DEBUG|INFO |WARNING|ERROR|CRITICAL) \S+ \[[^\]]*\] ")


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


@pytest.fixture(autouse=True)
def reset_logging():
    yield
    root = logging.getLogger(logsetup.ROOT)
    for h in logsetup._handlers:
        root.removeHandler(h)
        h.close()
    logsetup._handlers.clear()
    with logsetup._secrets_lock:
        logsetup._secrets.clear()


@pytest.fixture
def paths(tmp_path):
    return Paths(tmp_path / "config.toml", tmp_path / "a.espedy")


def read_log(paths):
    for h in logsetup._handlers:
        h.flush()
    return (paths.log_dir / "espedy.log").read_text(encoding="utf-8")


def test_paths_default_log_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("ESPEDY_HOME", str(tmp_path))
    assert Paths.default().log_dir == tmp_path / "logs"
    monkeypatch.delenv("ESPEDY_HOME")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert Paths.default().log_dir == tmp_path / "state" / "espedy"
    assert Paths(tmp_path / "c.toml", tmp_path / "a").log_dir == tmp_path / "logs"


def test_file_and_dir_are_private_whatever_the_umask(paths):
    old = os.umask(0)
    try:
        assert setup_logging(paths) == paths.log_dir / "espedy.log"
        logging.getLogger("espedy.test").info("hello")
    finally:
        os.umask(old)
    assert oct(paths.log_dir.stat().st_mode & 0o777) == "0o700"
    assert oct((paths.log_dir / "espedy.log").stat().st_mode & 0o777) == "0o600"


def test_existing_loose_file_is_tightened(paths):
    paths.log_dir.mkdir(parents=True)
    f = paths.log_dir / "espedy.log"
    f.write_text("")
    f.chmod(0o644)
    setup_logging(paths)
    assert oct(f.stat().st_mode & 0o777) == "0o600"


def test_record_format(paths):
    setup_logging(paths)
    logging.getLogger("espedy.core.sync.engine").info("folder %s: +%d", "INBOX", 3)
    line = read_log(paths).splitlines()[-1]
    assert RECORD.match(line), line
    assert line.endswith("INFO  espedy.core.sync.engine [MainThread] folder INBOX: +3")


def test_level_filters(paths):
    setup_logging(paths, level="WARNING")
    logging.getLogger("espedy.x").info("quiet")
    logging.getLogger("espedy.x").warning("loud")
    text = read_log(paths)
    assert "quiet" not in text and "loud" in text


def test_hostile_text_stays_on_one_escaped_line(paths):
    setup_logging(paths)
    hostile = ("Junk\r\n2026-01-01T00:00:00.000+00:00 INFO  espedy.fake [x] forged"
               "\x1b[31m\x1b]52;c;aGk=\x07\u2028\u202eevil\x85")
    logging.getLogger("espedy.core.imap").warning("folder %s", hostile)
    lines = read_log(paths).splitlines()
    forged = [l for l in lines if "forged" in l]
    assert len(forged) == 1 and RECORD.match(forged[0])
    assert "\\r\\n2026-01-01" in forged[0]
    for bad in ("\x1b", "\x07", "\u2028", "\u202e", "\x85"):
        assert bad not in forged[0]


def test_traceback_lines_are_indented_and_escaped(paths):
    setup_logging(paths)
    try:
        raise ValueError("bad reply\n2026-01-01T00:00:00.000+00:00 CRITICAL fake \x1b[2J")
    except ValueError:
        logging.getLogger("espedy.x").exception("protocol trouble")
    lines = read_log(paths).splitlines()
    first = next(i for i, l in enumerate(lines) if "protocol trouble" in l)
    tail = lines[first + 1:]
    assert any("Traceback" in l for l in tail)
    assert any("ValueError: bad reply" in l for l in tail)
    assert all(l.startswith(logsetup.INDENT) for l in tail)
    assert not any(RECORD.match(l) for l in tail)
    assert "\x1b" not in "".join(tail)


def test_rotation(paths):
    setup_logging(paths, max_bytes=2000)
    for i in range(200):
        logging.getLogger("espedy.x").info("line %d %s", i, "x" * 50)
    files = sorted(p.name for p in paths.log_dir.iterdir() if p.name.startswith("espedy.log"))
    assert files == ["espedy.log"] + ["espedy.log.%d" % i for i in range(1, 6)]
    for name in files:
        assert (paths.log_dir / name).stat().st_size <= 2000
        assert oct((paths.log_dir / name).stat().st_mode & 0o777) == "0o600"


def test_unwritable_dir_falls_back_to_stderr(tmp_path, capsys):
    (tmp_path / "file").write_text("")
    bad = Paths(tmp_path / "c.toml", tmp_path / "a", tmp_path / "file" / "logs")
    assert setup_logging(bad) is None
    assert logsetup.log_file() is None
    logging.getLogger("espedy.x").info("still recorded")
    err = capsys.readouterr().err
    assert "cannot write the log" in err and "logging to stderr" in err
    assert "still recorded" in err


def test_console_mirror(paths, capsys):
    setup_logging(paths, console=True)
    logging.getLogger("espedy.x").info("both places")
    assert "both places" in capsys.readouterr().err
    assert "both places" in read_log(paths)


def test_setup_twice_replaces_handlers(tmp_path, paths):
    setup_logging(paths)
    other = Paths(tmp_path / "b" / "c.toml", tmp_path / "b" / "a")
    setup_logging(other)
    logging.getLogger("espedy.x").info("second profile")
    assert "second profile" in read_log(other)
    assert "second profile" not in read_log(paths)


def test_registered_secrets_are_redacted(paths):
    setup_logging(paths)
    register_secret("hunter2-pass")
    register_secret(b"tok-abcdef")
    register_secret("ab")                       # too short to redact safely
    log = logging.getLogger("espedy.x")
    log.info("login with %s", "hunter2-pass")
    try:
        raise RuntimeError("server said: tok-abcdef")
    except RuntimeError:
        log.exception("refresh failed")
    text = read_log(paths)
    assert "hunter2-pass" not in text and "tok-abcdef" not in text
    assert "login with ***" in text and "server said: ***" in text


def test_logging_errors_never_raise(paths):
    setup_logging(paths)
    logging.getLogger("espedy.x").info("%d", "not a number")   # must not raise
    assert "unformattable" in read_log(paths)


# -- exceptions --------------------------------------------------------------

def test_thread_exception_is_logged(paths, monkeypatch):
    setup_logging(paths)
    seen = []
    monkeypatch.setattr(threading, "excepthook", seen.append)
    monkeypatch.setattr(logsetup, "_hooks_installed", False)
    logsetup.install_hooks()

    def boom():
        raise RuntimeError("worker died")
    t = threading.Thread(target=boom, name="worker-7")
    t.start()
    t.join()
    text = read_log(paths)
    assert "CRITICAL espedy [worker-7] unhandled exception in thread worker-7" in text
    assert "RuntimeError: worker died" in text
    assert len(seen) == 1                       # the previous hook still runs


def test_run_async_logs_unretrieved_task_exception(paths):
    setup_logging(paths)

    async def boom():
        raise ValueError("nobody awaited me")

    async def main():
        t = asyncio.ensure_future(boom())
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        del t
        gc.collect()
        return 42

    assert run_async(main()) == 42
    text = read_log(paths)
    assert "ERROR espedy.asyncio" in text
    assert "ValueError: nobody awaited me" in text


def test_run_async_propagates(paths):
    setup_logging(paths)

    async def fail():
        raise KeyError("x")
    with pytest.raises(KeyError):
        run_async(fail())


def _run_child(tmp_path, code):
    env = dict(os.environ, PYTHONPATH=str(REPO))
    env.pop("PYTHONFAULTHANDLER", None)
    return subprocess.run(
        [sys.executable, "-c",
         "from pathlib import Path\n"
         "from espedy.app.config import Paths\n"
         "from espedy.app.logsetup import setup_logging\n"
         "setup_logging(Paths(Path(%r) / 'c.toml', Path(%r) / 'a'))\n" % (
             str(tmp_path), str(tmp_path)) + code],
        env=env, capture_output=True, text=True, timeout=60)


def test_main_thread_exception_is_logged(tmp_path):
    r = _run_child(tmp_path, "raise LookupError('top level')\n")
    assert r.returncode == 1
    assert "LookupError: top level" in r.stderr          # previous hook kept
    text = (tmp_path / "logs" / "espedy.log").read_text()
    assert "CRITICAL espedy [MainThread] unhandled exception" in text
    assert "LookupError: top level" in text


def test_hard_crash_goes_to_crash_log(tmp_path):
    r = _run_child(tmp_path, "import faulthandler\nfaulthandler._sigsegv()\n")
    assert r.returncode != 0
    crash = (tmp_path / "logs" / "crash.log")
    assert "Fatal Python error" in crash.read_text()
    assert oct(crash.stat().st_mode & 0o777) == "0o600"


def test_cli_internal_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ESPEDY_PASSPHRASE", "archive-pw")
    paths = Paths(tmp_path / "config.toml", tmp_path / "a.espedy")
    assert cli.main(["init"], paths=paths, secrets=MemoryStore(), out=lambda *a: None) == 0

    def broken(self):
        raise ZeroDivisionError("oops")
    monkeypatch.setattr(cli.App, "folders", broken)
    assert cli.main(["folders"], paths=paths, secrets=MemoryStore()) == 2
    err = capsys.readouterr().err
    assert "espedy: internal error, see %s" % (paths.log_dir / "espedy.log") in err
    assert "Traceback" not in err
    text = read_log(paths)
    assert "command folders" in text
    assert "ERROR espedy.app.cli [MainThread] internal error" in text
    assert "ZeroDivisionError: oops" in text


def test_cli_known_error_logged_without_traceback(tmp_path, capsys):
    paths = Paths(tmp_path / "config.toml", tmp_path / "a.espedy")
    assert cli.main(["folders"], paths=paths, secrets=MemoryStore()) == 1
    assert "espedy:" in capsys.readouterr().err
    lines = read_log(paths).splitlines()
    errors = [i for i, l in enumerate(lines) if " ERROR " in l]
    assert len(errors) == 1
    assert lines[errors[0]:][1:] == []                    # no traceback follows


def test_event_guard_keeps_loop_alive(paths):
    setup_logging(paths)
    reported = []
    guard = EventGuard(lambda: reported.append(1), limit=3)

    def handle(ev):
        if ev == "bad":
            raise AttributeError("widget gone")
        return ev != "quit"
    assert guard(handle, "bad") is True
    assert guard(handle, "ok") is True and guard.failures == 0
    assert guard(handle, "quit") is False
    assert guard(handle, "bad") is True and guard(handle, "bad") is True
    assert guard(handle, "bad") is False                   # third in a row
    assert len(reported) == 4
    text = read_log(paths)
    assert "AttributeError: widget gone" in text
    assert "3 failures in a row" in text


def test_event_guard_survives_failing_reporter(paths):
    setup_logging(paths)

    def report():
        raise RuntimeError("status line broken")

    def handle(_ev):
        raise ValueError("first")
    assert EventGuard(report)(handle, None) is True
    assert "status line broken" in read_log(paths)


def test_sync_runner_logs_failure(paths):
    setup_logging(paths)
    runner = SyncRunner()

    def fail():
        raise ConnectionError("server went away")
    assert runner.start(fail)
    assert runner.done.wait(5)
    assert runner.status == "sync failed: server went away"
    text = read_log(paths)
    assert "syncing failed" in text and "ConnectionError: server went away" in text
