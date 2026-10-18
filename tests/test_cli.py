# SPDX-License-Identifier: GPL-3.0-or-later
import asyncio
import threading

import pytest

from espedy.app import cli
from espedy.app.config import AccountConfig, ConfigError, Paths, dumps, load_accounts
from espedy.app.secrets import MemoryStore
from espedy.core.store import kdf
from tests.fakeimap import FakeImapServer, make_tls_contexts

MAIL = (b"From: Ada <ada@x.org>\r\nTo: me@x.org\r\nSubject: Hello wumpus\r\n"
        b"Date: Sat, 17 Oct 2026 10:00:00 +0000\r\nMessage-ID: <1@x.org>\r\n"
        b"\r\nThe quick brown fox.\r\n")


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


class ServerThread:
    def __init__(self, tmp_path):
        self.ctx_server, _ = make_tls_contexts(tmp_path)
        self.cafile = tmp_path / "cert.pem"
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.srv = FakeImapServer(tls=self.ctx_server)
        self.loop.run_until_complete(self.srv.start())
        self.ready.set()
        self.loop.run_forever()

    def __enter__(self):
        self.thread.start()
        self.ready.wait(5)
        return self

    def __exit__(self, *exc):
        fut = asyncio.run_coroutine_threadsafe(self.srv.stop(), self.loop)
        fut.result(5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)

    def deliver(self, box, raw):
        self.loop.call_soon_threadsafe(self.srv.deliver, box, raw)


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("ESPEDY_HOME", str(home))
    monkeypatch.setenv("ESPEDY_PASSPHRASE", "archive-pw")
    monkeypatch.setenv("ESPEDY_IMAP_PASSWORD", "secret")
    monkeypatch.delenv("ESPEDY_CAFILE", raising=False)
    lines = []

    def run(*argv, secrets=None):
        return cli.main(list(argv), paths=Paths.default(), secrets=secrets,
                        out=lines.append)
    return run, lines, home


def test_end_to_end(tmp_path, env, monkeypatch, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("ESPEDY_CAFILE", str(server.cafile))
        server.deliver("INBOX", MAIL)
        assert run("init", secrets=secrets) == 0
        assert run("account", "add", "home", "--host", "127.0.0.1",
                   "--port", str(server.srv.port), "--user", "ada",
                   secrets=secrets) == 0
        assert secrets.get("imap:home") == "secret"
        cfg = (home / "config.toml").read_text()
        assert "secret" not in cfg and "archive-pw" not in cfg
        assert oct((home / "config.toml").stat().st_mode & 0o777) == "0o600"

        lines.clear()
        assert run("sync", secrets=secrets) == 0
        assert any("INBOX" in l and "+1" in l for l in lines)

        lines.clear()
        assert run("folders", secrets=secrets) == 0
        assert any("home/INBOX" in l and "[1]" in l for l in lines)

        lines.clear()
        assert run("list", "INBOX", secrets=secrets) == 0
        assert "Hello wumpus" in lines[0] and lines[0].lstrip().startswith("1")
        assert lines[0].split()[1] == "N"       # unread before 'read' 

        lines.clear()
        assert run("show", "1", secrets=secrets) == 0
        assert "Subject: Hello wumpus" in lines and \
            any("quick brown fox" in l for l in lines)

        lines.clear()
        assert run("search", "wumpus", secrets=secrets) == 0
        assert "Hello wumpus" in lines[0]

        lines.clear()
        assert run("read", "1", secrets=secrets) == 0
        assert any("waiting for 'espedy sync'" in l for l in lines)
        lines.clear()
        assert run("sync", secrets=secrets) == 0
        assert any("pushed 1 change" in l for l in lines)
        lines.clear()
        assert run("list", "INBOX", secrets=secrets) == 0
        assert lines[0].split()[1] != "N"       # no longer unread

        server.deliver("INBOX", MAIL.replace(b"<1@", b"<2@"))
        lines.clear()
        assert run("sync", "home", secrets=secrets) == 0
        assert any("INBOX" in l and "+1" in l for l in lines)

    # raw archive file leaks nothing
    blob = (home / "profile.espedy").read_bytes()
    assert b"wumpus" not in blob and b"SQLite" not in blob


def test_errors_return_nonzero(tmp_path, env, monkeypatch, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    assert run("folders", secrets=secrets) == 1                 # no archive
    assert "espedy init" in capsys.readouterr().err
    assert run("sync", secrets=secrets) == 1                    # no accounts
    assert run("init", secrets=secrets) == 0
    assert run("init", secrets=secrets) == 1                    # already there
    monkeypatch.setenv("ESPEDY_PASSPHRASE", "wrong")
    assert run("folders", secrets=secrets) == 1
    assert "wrong passphrase" in capsys.readouterr().err
    monkeypatch.setenv("ESPEDY_PASSPHRASE", "archive-pw")
    assert run("sync", "nope", secrets=secrets) == 1
    assert run("show", "99", secrets=secrets) == 1


def test_plaintext_account_needs_explicit_opt_in(env):
    run, lines, home = env
    secrets = MemoryStore()
    assert run("init", secrets=secrets) == 0
    assert run("account", "add", "x", "--host", "h", "--user", "u",
               "--security", "none", secrets=secrets) == 1
    assert run("account", "add", "x", "--host", "h", "--user", "u",
               "--security", "none", "--allow-insecure", secrets=secrets) == 0


def test_config_roundtrip_and_hostile_values(tmp_path):
    acc = AccountConfig('we"ird\\name\n', "h.example", "u@x", 993)
    path = tmp_path / "c.toml"
    path.write_text(dumps([acc]))
    assert load_accounts(path) == [acc]
    path.write_text('[[account]]\nname="a"\nhost="h"\nusername="u"\nevil=1\n')
    with pytest.raises(ConfigError):
        load_accounts(path)
    path.write_text('[[account]]\nname="a"\nhost="h"\nusername="u"\nsecurity="none"\n')
    with pytest.raises(ConfigError):
        load_accounts(path)
