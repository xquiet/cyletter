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

from cyletter.app import cli, logsetup
from cyletter.app.config import Paths
from cyletter.app.logsetup import register_secret, run_async, setup_logging
from cyletter.app.secrets import MemoryStore
from cyletter.app.viewmodel import EventGuard, SyncRunner
from cyletter.core.store import kdf

REPO = Path(__file__).resolve().parent.parent
RECORD = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d "
                    r"(DEBUG|INFO |WARNING|ERROR|CRITICAL) \S+ \[[^\]]*\] ")


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


@pytest.fixture(autouse=True)
def reset_logging(monkeypatch):
    for var in (logsetup.LEVEL_ENV, logsetup.FILE_ENV, logsetup.TRACE_ENV):
        monkeypatch.delenv(var, raising=False)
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
    return Paths(tmp_path / "config.toml", tmp_path / "a.cyletter")


def read_log(paths):
    for h in logsetup._handlers:
        h.flush()
    return (paths.log_dir / "cyletter.log").read_text(encoding="utf-8")


def test_paths_default_log_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("CYLETTER_HOME", str(tmp_path))
    assert Paths.default().log_dir == tmp_path / "logs"
    monkeypatch.delenv("CYLETTER_HOME")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert Paths.default().log_dir == tmp_path / "state" / "cyletter"
    assert Paths(tmp_path / "c.toml", tmp_path / "a").log_dir == tmp_path / "logs"


def test_file_and_dir_are_private_whatever_the_umask(paths):
    old = os.umask(0)
    try:
        assert setup_logging(paths) == paths.log_dir / "cyletter.log"
        logging.getLogger("cyletter.test").info("hello")
    finally:
        os.umask(old)
    assert oct(paths.log_dir.stat().st_mode & 0o777) == "0o700"
    assert oct((paths.log_dir / "cyletter.log").stat().st_mode & 0o777) == "0o600"


def test_existing_loose_file_is_tightened(paths):
    paths.log_dir.mkdir(parents=True)
    f = paths.log_dir / "cyletter.log"
    f.write_text("")
    f.chmod(0o644)
    setup_logging(paths)
    assert oct(f.stat().st_mode & 0o777) == "0o600"


def test_record_format(paths):
    setup_logging(paths)
    logging.getLogger("cyletter.core.sync.engine").info("folder %s: +%d", "INBOX", 3)
    line = read_log(paths).splitlines()[-1]
    assert RECORD.match(line), line
    assert line.endswith("INFO  cyletter.core.sync.engine [MainThread] folder INBOX: +3")


def test_level_filters(paths):
    setup_logging(paths, level="WARNING")
    logging.getLogger("cyletter.x").info("quiet")
    logging.getLogger("cyletter.x").warning("loud")
    text = read_log(paths)
    assert "quiet" not in text and "loud" in text


def test_hostile_text_stays_on_one_escaped_line(paths):
    setup_logging(paths)
    hostile = ("Junk\r\n2026-01-01T00:00:00.000+00:00 INFO  cyletter.fake [x] forged"
               "\x1b[31m\x1b]52;c;aGk=\x07\u2028\u202eevil\x85")
    logging.getLogger("cyletter.core.imap").warning("folder %s", hostile)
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
        logging.getLogger("cyletter.x").exception("protocol trouble")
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
        logging.getLogger("cyletter.x").info("line %d %s", i, "x" * 50)
    files = sorted(p.name for p in paths.log_dir.iterdir() if p.name.startswith("cyletter.log"))
    assert files == ["cyletter.log"] + ["cyletter.log.%d" % i for i in range(1, 6)]
    for name in files:
        assert (paths.log_dir / name).stat().st_size <= 2000
        assert oct((paths.log_dir / name).stat().st_mode & 0o777) == "0o600"


def test_unwritable_dir_falls_back_to_stderr(tmp_path, capsys):
    (tmp_path / "file").write_text("")
    bad = Paths(tmp_path / "c.toml", tmp_path / "a", tmp_path / "file" / "logs")
    assert setup_logging(bad) is None
    assert logsetup.log_file() is None
    logging.getLogger("cyletter.x").info("still recorded")
    err = capsys.readouterr().err
    assert "cannot write the log" in err and "logging to stderr" in err
    assert "still recorded" in err


def test_console_mirror(paths, capsys):
    setup_logging(paths, console=True)
    logging.getLogger("cyletter.x").info("both places")
    assert "both places" in capsys.readouterr().err
    assert "both places" in read_log(paths)


def test_setup_twice_replaces_handlers(tmp_path, paths):
    setup_logging(paths)
    other = Paths(tmp_path / "b" / "c.toml", tmp_path / "b" / "a")
    setup_logging(other)
    logging.getLogger("cyletter.x").info("second profile")
    assert "second profile" in read_log(other)
    assert "second profile" not in read_log(paths)


def test_registered_secrets_are_redacted(paths):
    setup_logging(paths)
    register_secret("hunter2-pass")
    register_secret(b"tok-abcdef")
    register_secret("ab")                       # too short to redact safely
    log = logging.getLogger("cyletter.x")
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
    logging.getLogger("cyletter.x").info("%d", "not a number")   # must not raise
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
    assert "CRITICAL cyletter [worker-7] unhandled exception in thread worker-7" in text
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
    assert "ERROR cyletter.asyncio" in text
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
         "from cyletter.app.config import Paths\n"
         "from cyletter.app.logsetup import setup_logging\n"
         "setup_logging(Paths(Path(%r) / 'c.toml', Path(%r) / 'a'))\n" % (
             str(tmp_path), str(tmp_path)) + code],
        env=env, capture_output=True, text=True, timeout=60)


def test_a_library_basicconfig_does_not_put_the_log_on_stderr(tmp_path):
    # dbus-python calls logging.basicConfig() when KWallet introspection
    # fails; the log then scribbled over the ncurses screen.
    r = _run_child(tmp_path,
                   "import logging\n"
                   "logging.basicConfig()\n"
                   "logging.getLogger('cyletter.app.gui').info('window opened')\n"
                   "logging.getLogger('dbus.proxies').error('Introspect error')\n")
    assert r.returncode == 0
    assert r.stderr == ""
    assert "window opened" in (tmp_path / "logs" / "cyletter.log").read_text()


def test_main_thread_exception_is_logged(tmp_path):
    r = _run_child(tmp_path, "raise LookupError('top level')\n")
    assert r.returncode == 1
    assert "LookupError: top level" in r.stderr          # previous hook kept
    text = (tmp_path / "logs" / "cyletter.log").read_text()
    assert "CRITICAL cyletter [MainThread] unhandled exception" in text
    assert "LookupError: top level" in text


def test_hard_crash_goes_to_crash_log(tmp_path):
    r = _run_child(tmp_path, "import faulthandler\nfaulthandler._sigsegv()\n")
    assert r.returncode != 0
    crash = (tmp_path / "logs" / "crash.log")
    assert "Fatal Python error" in crash.read_text()
    assert oct(crash.stat().st_mode & 0o777) == "0o600"


def test_cli_internal_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CYLETTER_PASSPHRASE", "archive-pw")
    paths = Paths(tmp_path / "config.toml", tmp_path / "a.cyletter")
    assert cli.main(["init"], paths=paths, secrets=MemoryStore(), out=lambda *a: None) == 0

    def broken(self):
        raise ZeroDivisionError("oops")
    monkeypatch.setattr(cli.App, "folders", broken)
    assert cli.main(["folders"], paths=paths, secrets=MemoryStore()) == 2
    err = capsys.readouterr().err
    assert "cyletter: internal error, see %s" % (paths.log_dir / "cyletter.log") in err
    assert "Traceback" not in err
    text = read_log(paths)
    assert "command folders" in text
    assert "ERROR cyletter.app.cli [MainThread] internal error" in text
    assert "ZeroDivisionError: oops" in text


def test_cli_known_error_logged_without_traceback(tmp_path, capsys):
    paths = Paths(tmp_path / "config.toml", tmp_path / "a.cyletter")
    assert cli.main(["folders"], paths=paths, secrets=MemoryStore()) == 1
    assert "cyletter:" in capsys.readouterr().err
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


# -- what core records ---------------------------------------------------------

def test_session_is_recorded_without_secrets_or_mail(tmp_path, monkeypatch):
    from tests.test_cli import MAIL, ServerThread
    home = tmp_path / "home"
    monkeypatch.setenv("CYLETTER_HOME", str(home))
    monkeypatch.setenv("CYLETTER_PASSPHRASE", "archive-pw-77")
    monkeypatch.setenv("CYLETTER_IMAP_PASSWORD", "imap-pw-1234")
    secrets = MemoryStore()

    def run(*argv):
        return cli.main(list(argv), paths=Paths.default(), secrets=secrets,
                        out=lambda *a: None)
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        server.srv.users["ada"] = server.smtp.users["ada"] = "imap-pw-1234"
        server.deliver("INBOX", MAIL)
        assert run("init") == 0
        assert run("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
                   "--port", str(server.srv.port), "--email", "ada@x.org",
                   "--smtp-host", "127.0.0.1", "--smtp-port", str(server.smtp.port),
                   "--smtp-security", "tls") == 0
        assert run("sync") == 0
        assert run("compose", "--to", "bob@x.org", "--subject", "Secret plans",
                   "-m", "Meet at noon") == 0
        assert run("sync") == 0
    text = (home / "logs" / "cyletter.log").read_text()
    for expected in ("created archive", "opened archive", "connecting to 127.0.0.1",
                     "certificate", "logged in as 'ada' (LOGIN)", "sync started",
                     "'INBOX': full listing, +1 -0", "outbox 1: sending, 1 recipient(s)",
                     "connecting to SMTP 127.0.0.1", "outbox 1 accepted",
                     "Sent copy filed", "disconnected"):
        assert expected in text, expected
    for secret in ("archive-pw-77", "imap-pw-1234", "Hello wumpus", "quick brown fox",
                   "Secret plans", "Meet at noon", "ada@x.org", "bob@x.org"):
        assert secret not in text, secret


def test_refused_login_is_recorded(tmp_path, monkeypatch):
    from tests.test_cli import ServerThread
    home = tmp_path / "home"
    monkeypatch.setenv("CYLETTER_HOME", str(home))
    monkeypatch.setenv("CYLETTER_PASSPHRASE", "archive-pw")
    monkeypatch.setenv("CYLETTER_IMAP_PASSWORD", "hunter2-wrong-password")
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        for argv in (["init"], ["account", "add", "home", "--host", "127.0.0.1",
                                "--user", "ada", "--port", str(server.srv.port)]):
            assert cli.main(argv, paths=Paths.default(), secrets=secrets,
                            out=lambda *a: None) == 0
        assert cli.main(["sync"], paths=Paths.default(), secrets=secrets,
                        out=lambda *a: None) == 1
    text = (home / "logs" / "cyletter.log").read_text()
    assert "login as 'ada' refused (LOGIN): NO bad credentials" in text
    assert "hunter2" not in text


def test_untrusted_certificate_is_recorded(paths, tmp_path):
    from cyletter.core.imap import ImapClient
    from tests.fakeimap import FakeImapServer, make_tls_contexts
    setup_logging(paths)
    ctx_server, _ = make_tls_contexts(tmp_path)

    async def main():
        srv = FakeImapServer(tls=ctx_server)
        await srv.start()
        try:
            with pytest.raises(Exception):
                await ImapClient("127.0.0.1", srv.port).connect()
        finally:
            await srv.stop()
    asyncio.run(main())
    assert "certificate verification failed" in read_log(paths)


def test_protocol_error_logs_the_escaped_line(paths):
    from cyletter.core.imap import ImapClient, ProtocolError
    setup_logging(paths)

    async def main():
        async def greet(reader, writer):
            writer.write(b"* OK hi\x1b]52;c;aGk=\x07\r2026-01-01 forged\x00\r\n")
            await writer.drain()
            await reader.read()
        server = await asyncio.start_server(greet, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            client = ImapClient("127.0.0.1", port, security="none", allow_insecure=True)
            with pytest.raises(ProtocolError):
                await client.connect()
            await client.close()
        finally:
            server.close()
    asyncio.run(main())
    lines = [l for l in read_log(paths).splitlines() if "protocol error" in l]
    assert len(lines) == 1
    assert "NUL byte in response" in lines[0] and "\\r2026-01-01 forged" in lines[0]
    assert "\x1b" not in lines[0] and "\x07" not in lines[0]


def test_archive_open_and_wrong_passphrase(paths):
    from cyletter.core.store import Archive, WrongPassphrase
    setup_logging(paths)
    Archive.create(paths.archive, "right-pass").close()
    with pytest.raises(WrongPassphrase):
        Archive.open(paths.archive, "wrong-pass")
    Archive.open(paths.archive, "right-pass").close()
    text = read_log(paths)
    assert "WARNING cyletter.core.store.archive" in text and "wrong passphrase" in text
    assert "opened archive" in text and "KDF profile 1" in text
    assert "right-pass" not in text and "wrong-pass" not in text


def test_keyring_backend_skipped_once(paths):
    from cyletter.app.secrets import KeyringStore
    setup_logging(paths)

    class Broken:
        def get_password(self, service, key):
            raise RuntimeError("no bus")

        def set_password(self, service, key, value):
            raise RuntimeError("no bus")

    class Working:
        store = {}

        def get_password(self, service, key):
            return self.store.get(key)

        def set_password(self, service, key, value):
            self.store[key] = value

    class Chain:
        backends = [Broken(), Working()]
    ks = KeyringStore(Chain())
    ks.set("imap:home", "kr-secret-value")
    assert ks.get("imap:home") == "kr-secret-value"
    text = read_log(paths)
    assert text.count("skipped: RuntimeError: no bus") == 1
    assert "keyring backends:" in text
    assert "kr-secret-value" not in text and "imap:home" not in text


# -- switches ------------------------------------------------------------------

def test_level_priority(tmp_path, monkeypatch):
    from cyletter.app.config import Preferences, save_preferences
    from cyletter.app.logsetup import choose_level
    cfg = tmp_path / "config.toml"
    assert choose_level(None, cfg) == ("INFO", None)            # no file at all
    save_preferences(cfg, Preferences(log_level="WARNING"))
    assert choose_level(None, cfg) == ("WARNING", None)
    monkeypatch.setenv(logsetup.LEVEL_ENV, "debug")
    assert choose_level(None, cfg) == ("DEBUG", None)
    assert choose_level("ERROR", cfg) == ("ERROR", None)
    monkeypatch.setenv(logsetup.LEVEL_ENV, "chatty")
    level, problem = choose_level(None, cfg)
    assert level == "WARNING" and "CYLETTER_LOG_LEVEL=CHATTY ignored" in problem
    cfg.write_text("[preferences]\nlog_level = \"LOUD\"\n")     # broken config: default
    monkeypatch.delenv(logsetup.LEVEL_ENV)
    assert choose_level(None, cfg) == ("INFO", None)


def test_log_file_override(tmp_path, monkeypatch, paths):
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    shared.chmod(0o755)
    target = shared / "debug.log"
    monkeypatch.setenv(logsetup.FILE_ENV, str(target))
    assert setup_logging(paths) == target
    logging.getLogger("cyletter.x").info("over here")
    for h in logsetup._handlers:
        h.flush()
    assert "over here" in target.read_text()
    assert oct(target.stat().st_mode & 0o777) == "0o600"
    assert oct(shared.stat().st_mode & 0o777) == "0o755"      # not ours to chmod
    assert not paths.log_dir.exists()
    monkeypatch.setenv(logsetup.FILE_ENV, str(tmp_path / "new" / "x.log"))
    setup_logging(paths)
    assert oct((tmp_path / "new").stat().st_mode & 0o777) == "0o700"


def test_cli_switches(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CYLETTER_PASSPHRASE", "archive-pw")
    paths = Paths(tmp_path / "config.toml", tmp_path / "a.cyletter")

    def run(*argv):
        return cli.main(list(argv), paths=paths, secrets=MemoryStore(),
                        out=lambda *a: None)
    assert run("init") == 0
    assert run("-v", "folders") == 0
    assert "command folders" in capsys.readouterr().err        # -v mirrors to stderr
    assert run("--log-level", "debug", "folders") == 0
    assert logsetup.current_level() == "DEBUG"
    assert "command folders" not in capsys.readouterr().err
    assert run("settings", "--log-level", "warning") == 0
    assert "log_level = \"WARNING\"" in paths.config_file.read_text()
    assert run("folders") == 0
    assert logsetup.current_level() == "WARNING"
    monkeypatch.setenv(logsetup.LEVEL_ENV, "ERROR")
    assert run("folders") == 0
    assert logsetup.current_level() == "ERROR"
    assert run("--log-level", "INFO", "folders") == 0
    assert logsetup.current_level() == "INFO"
    with pytest.raises(SystemExit):
        run("--log-level", "LOUD", "folders")


def test_capture_gets_info_while_file_records_warnings(paths):
    setup_logging(paths, level="WARNING")
    log = logging.getLogger("cyletter.core.sync.engine")
    with logsetup.capture() as lines:
        log.info("'INBOX': full listing, +3 -0")
        log.debug("not in the report")
        log.warning("change 4 (move) dropped: NO gone\r\nforged")
        try:
            raise ConnectionError("server went away")
        except ConnectionError:
            logging.getLogger("cyletter.app.viewmodel").exception("syncing failed")
    log.warning("after the run")
    lines = list(lines)
    assert len(lines) == 3
    assert re.match(r"^\d\d:\d\d:\d\d INFO    'INBOX': full listing", lines[0])
    assert "WARNING change 4 (move) dropped: NO gone\\r\\nforged" in lines[1]
    assert lines[2].endswith("syncing failed: ConnectionError: server went away")
    assert logsetup.problems(lines) == lines[1:]
    text = read_log(paths)
    assert "full listing" not in text and "dropped" in text


def test_capture_redacts(paths):
    setup_logging(paths)
    register_secret("capture-secret")
    with logsetup.capture() as lines:
        logging.getLogger("cyletter.x").warning("echo capture-secret")
    assert list(lines)[0].endswith("echo ***")


def test_set_level_applies_at_once(paths):
    setup_logging(paths, level="ERROR")
    logsetup.set_level("DEBUG")
    assert logsetup.current_level() == "DEBUG"
    logging.getLogger("cyletter.x").debug("now visible")
    assert "now visible" in read_log(paths)


def test_outbox_failure_hides_addresses(paths):
    from cyletter.core.smtp import SmtpPermanent
    from cyletter.core.smtp.outbox import send_outbox

    class Archive:
        def outbox_items(self, account_id, state):
            if state != "queued":
                return []
            return [{"id": 7, "send_after": 0, "mail_from": "ada@x.org",
                     "rcpts": ["bob@x.org"]}]

        def outbox_claim(self, oid, now):
            return True

        def outbox_raw(self, oid):
            return b"raw"

        def outbox_update(self, *a, **k):
            pass

    class Sender:
        async def send(self, *a):
            raise SmtpPermanent("all recipients refused: {'bob@x.org': (550, b'no')}")
    setup_logging(paths)
    asyncio.run(send_outbox(Archive(), 1, Sender()))
    text = read_log(paths)
    assert "outbox 7 failed: all recipients refused: {'(address)'" in text
    assert "bob@x.org" not in text


def test_account_setup_and_gui_side_records(paths, monkeypatch):
    from cyletter.app import accountsetup
    setup_logging(paths, level="DEBUG")
    accountsetup.guess("someone@example.org")
    accountsetup.guess("someone@gmail.com")
    from cyletter.app.config import AccountConfig, load_accounts, save_accounts
    save_accounts(paths.config_file, [AccountConfig("a", "imap.example.org", "u")])
    assert len(load_accounts(paths.config_file)) == 1
    text = read_log(paths)
    assert "server guess: usual host names, IMAP imap.example.org" in text
    assert "server guess: google, IMAP imap.gmail.com" in text
    assert "1 account(s)" in text
    assert "someone@" not in text
