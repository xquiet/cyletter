# SPDX-License-Identifier: GPL-3.0-or-later
import asyncio
import threading

import pytest

from cyletter.app import cli
from cyletter.app.config import AccountConfig, ConfigError, Paths, dumps, load_accounts
from cyletter.app.secrets import KeyringStore, MemoryStore, SecretError
from cyletter.core.store import kdf
from tests.fakeimap import FakeImapServer, make_tls_contexts
from tests.fakesmtp import FakeSmtpServer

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
        self.smtp = FakeSmtpServer(tls=self.ctx_server)
        self.loop.run_until_complete(self.srv.start())
        self.loop.run_until_complete(self.smtp.start())
        self.srv.box("Sent")
        self.srv.attrs["Sent"] = "\\HasNoChildren \\Sent"
        self.ready.set()
        self.loop.run_forever()

    def __enter__(self):
        self.thread.start()
        self.ready.wait(5)
        return self

    def __exit__(self, *exc):
        asyncio.run_coroutine_threadsafe(self.srv.stop(), self.loop).result(5)
        asyncio.run_coroutine_threadsafe(self.smtp.stop(), self.loop).result(5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)

    def deliver(self, box, raw):
        self.loop.call_soon_threadsafe(self.srv.deliver, box, raw)


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("CYLETTER_HOME", str(home))
    monkeypatch.setenv("CYLETTER_PASSPHRASE", "archive-pw")
    monkeypatch.setenv("CYLETTER_IMAP_PASSWORD", "secret")
    monkeypatch.delenv("CYLETTER_CAFILE", raising=False)
    lines = []

    def run(*argv, secrets=None):
        return cli.main(list(argv), paths=Paths.default(), secrets=secrets,
                        out=lines.append)
    return run, lines, home


def test_end_to_end(tmp_path, env, monkeypatch, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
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
        assert any("waiting for 'cyletter sync'" in l for l in lines)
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
    blob = (home / "profile.cyletter").read_bytes()
    assert b"wumpus" not in blob and b"SQLite" not in blob


def test_first_sync_takes_the_newest_then_older_on_request(tmp_path, env,
                                                           monkeypatch):
    run, lines, _home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        for n in range(cli.WINDOW + 3):
            server.deliver("INBOX", MAIL.replace(b"<1@", b"<%d@" % n))
        assert run("init", secrets=secrets) == 0
        assert run("account", "add", "home", "--host", "127.0.0.1",
                   "--port", str(server.srv.port), "--user", "ada",
                   secrets=secrets) == 0
        lines.clear()
        assert run("sync", secrets=secrets) == 0
        assert any("INBOX" in l and "+%d " % cli.WINDOW in l for l in lines)
        lines.clear()
        assert run("list", "INBOX", secrets=secrets) == 0
        assert "cyletter older INBOX" in lines[-1]
        lines.clear()
        assert run("older", "INBOX", "-n", "2", secrets=secrets) == 0
        assert "2 older message(s); more on the server" in lines[-1]
        lines.clear()
        assert run("older", "INBOX", "--all", secrets=secrets) == 0
        assert lines[-1].strip() == "1 older message(s)"
        lines.clear()
        assert run("older", "INBOX", secrets=secrets) == 0
        assert "no older messages" in lines[-1]
        lines.clear()
        assert run("list", "INBOX", secrets=secrets) == 0
        assert len(lines) == cli.WINDOW + 3
        assert run("older", "INBOX", "-n", "0", secrets=secrets) == 1


def test_errors_return_nonzero(tmp_path, env, monkeypatch, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    assert run("folders", secrets=secrets) == 1                 # no archive
    assert "cyletter init" in capsys.readouterr().err
    assert run("sync", secrets=secrets) == 1                    # no accounts
    assert run("init", secrets=secrets) == 0
    assert run("init", secrets=secrets) == 1                    # already there
    monkeypatch.setenv("CYLETTER_PASSPHRASE", "wrong")
    assert run("folders", secrets=secrets) == 1
    assert "wrong passphrase" in capsys.readouterr().err
    monkeypatch.setenv("CYLETTER_PASSPHRASE", "archive-pw")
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


def test_compose_send_reply_end_to_end(tmp_path, env, monkeypatch, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        server.deliver("INBOX", MAIL)
        assert run("init", secrets=secrets) == 0
        # without sender settings composing is refused
        assert run("account", "add", "nosmtp", "--host", "127.0.0.1", "--user", "ada",
                   "--port", str(server.srv.port), secrets=secrets) == 0
        assert run("compose", "--to", "bob@x.org", "-m", "hi", secrets=secrets) == 1
        assert "able to send" in capsys.readouterr().err
        assert run("account", "list", secrets=secrets) == 0

    # fresh profile with a sending account
    import shutil
    shutil.rmtree(home)
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        server.deliver("INBOX", MAIL)
        assert run("init", secrets=secrets) == 0
        assert run("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
                   "--port", str(server.srv.port), "--email", "ada@x.org",
                   "--display-name", "Ada L", "--smtp-host", "127.0.0.1",
                   "--smtp-port", str(server.smtp.port), "--smtp-security", "tls",
                   secrets=secrets) == 0
        assert run("sync", secrets=secrets) == 0               # learn folders
        att = tmp_path / "note.txt"
        att.write_text("attached text")
        lines.clear()
        assert run("compose", "--to", "bob@x.org", "--bcc", "hid@x.org",
                   "--subject", "Grüße", "-m", "Body wörld", "--attach", str(att),
                   secrets=secrets) == 0
        assert "outbox #1" in lines[0]
        lines.clear()
        assert run("outbox", secrets=secrets) == 0
        assert "queued" in lines[0] and "bob@x.org" in lines[0]

        lines.clear()
        assert run("sync", secrets=secrets) == 0
        assert any("sent 1 message" in l for l in lines)
        (mf, rcpts, data), = server.smtp.messages
        assert mf == "ada@x.org" and rcpts == ["bob@x.org", "hid@x.org"]
        assert b"hid@x.org" not in data and b"From: Ada L <ada@x.org>" in data
        assert len(server.srv.boxes["Sent"].msgs) == 1       # filed in the same run
        assert run("sync", secrets=secrets) == 0
        assert len(server.srv.boxes["Sent"].msgs) == 1       # and not duplicated
        assert len(server.smtp.messages) == 1
        lines.clear()
        assert run("outbox", secrets=secrets) == 0
        assert lines == ["the outbox is empty"]

        # reply to the stored mail
        lines.clear()
        assert run("reply", "1", "-m", "Thanks!", secrets=secrets) == 0
        assert run("sync", secrets=secrets) == 0
        reply = server.smtp.messages[-1][2]
        assert b"Subject: Re: Hello wumpus" in reply and b"In-Reply-To: <1@x.org>" in reply
        assert server.smtp.messages[-1][1] == ["ada@x.org"]
        # a hard failure is kept for the user
        assert run("compose", "--to", "x@x.org", "-m", "z", secrets=secrets) == 0
        server.smtp.reject_rcpt.add("x@x.org")
        lines.clear()
        assert run("sync", secrets=secrets) == 0
        assert any("FAILED" in l for l in lines)
        lines.clear()
        assert run("outbox", secrets=secrets) == 0
        assert "failed" in lines[0]
        failed_id = lines[0].split()[0].lstrip("#")
        # retry is for failed mail only: a row SMTP already took ("sent", it
        # waits for its Sent copy) must never be queued again
        from cyletter.core.store import Archive
        archive_file = next(home.rglob("*.cyletter"))
        with Archive.open(archive_file, "archive-pw") as arch:
            arch.outbox_update(int(failed_id), state="sent")
        assert run("outbox", "retry", failed_id, secrets=secrets) == 1
        assert "not failed" in capsys.readouterr().err
        with Archive.open(archive_file, "archive-pw") as arch:
            assert arch.outbox_items()[0]["state"] == "sent"
            arch.outbox_update(int(failed_id), state="failed")
        assert run("outbox", "retry", failed_id, secrets=secrets) == 0
        assert run("outbox", "delete", failed_id, secrets=secrets) == 0
        assert run("outbox", "delete", "99", secrets=secrets) == 1


def test_attachments_list_and_save(tmp_path, env, capsys):
    from email.message import EmailMessage
    from cyletter.core.store import Archive
    run, lines, home = env
    secrets = MemoryStore()
    assert run("init", secrets=secrets) == 0
    m = EmailMessage()
    m["Subject"], m["From"] = "files", "z@x.org"
    m.set_content("see attached")
    m.add_attachment(b"PDFDATA", maintype="application", subtype="pdf",
                     filename="../../a.pdf")
    m.add_attachment(b"MZ", maintype="application", subtype="octet-stream",
                     filename="setup.exe")
    with Archive.open(home / "profile.cyletter", "archive-pw") as a:
        acc = a.add_account("x", "local")
        a.add_message(a.add_folder(acc, "In"), m.as_bytes())
    lines.clear()
    assert run("attachments", "1", secrets=secrets) == 0
    assert "a.pdf" in lines[0] and "[executable content]" not in lines[0]
    assert "[executable content]" in lines[1]
    out = tmp_path / "out"
    out.mkdir()
    assert run("attachments", "1", "--save", "1", "-d", str(out), secrets=secrets) == 0
    assert (out / "a.pdf").read_bytes() == b"PDFDATA"          # path stripped
    assert run("attachments", "1", "--save", "1", "-d", str(out), secrets=secrets) == 1
    assert "refusing to overwrite" in capsys.readouterr().err
    assert run("attachments", "1", "--save", "9", secrets=secrets) == 1


def test_terminal_escape_sequences_never_reach_the_terminal(tmp_path, env, capsys):
    from email.message import EmailMessage
    from cyletter.core.store import Archive
    run, lines, home = env
    secrets = MemoryStore()
    assert run("init", secrets=secrets) == 0
    m = EmailMessage()
    m["Subject"] = "hello\x1b[2J\x1b]0;pwned\x07\x1b]52;c;ZXZpbA==\x07"
    m["From"] = "evil\u202egnp.exe <z@x.org>"
    m.set_content("body \x1b[31mred\x1b[0m \x9b2J text")
    m.add_attachment(b"x", maintype="application", subtype="pdf",
                     filename="a\x1b]0;t\x07.pdf")
    with Archive.open(home / "profile.cyletter", "archive-pw") as a:
        acc = a.add_account("x\x1b[1m", "local")
        a.add_message(a.add_folder(acc, "F\x1b[5m"), m.as_bytes())
    for argv in (("folders",), ("list", "1"), ("show", "1"), ("attachments", "1"),
                 ("search", "hello")):
        lines.clear()
        run(*argv, secrets=secrets)
        joined = "\n".join(lines)
        assert "\x1b" not in joined and "\x9b" not in joined and "\u202e" not in joined, argv


def test_wrong_password_is_never_printed(tmp_path, env, monkeypatch, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        monkeypatch.setenv("CYLETTER_IMAP_PASSWORD", "hunter2-wrong-password")
        assert run("init", secrets=secrets) == 0
        assert run("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
                   "--port", str(server.srv.port), secrets=secrets) == 0
        assert run("sync", secrets=secrets) == 1
    seen = capsys.readouterr()
    assert "hunter2" not in seen.out + seen.err + "\n".join(lines)
    assert "hunter2" not in (home / "config.toml").read_text()


def test_settings_survive_account_changes_and_reject_bad_values(tmp_path):
    from cyletter.app.config import (Preferences, load_preferences, save_accounts,
                                   save_preferences)
    path = tmp_path / "c.toml"
    assert load_preferences(path) == Preferences()           # no file: defaults
    save_preferences(path, Preferences(delay_send=True, send_delay=90))
    save_accounts(path, [AccountConfig("a", "h", "u")])
    assert load_preferences(path) == Preferences(True, 90)
    assert [a.name for a in load_accounts(path)] == ["a"]
    for bad in ('delay_send = "yes"', "send_delay = -1", "send_delay = 99999999",
                "send_delay = true", "send_delay = 1.5", 'log_level = "debug"',
                'log_level = "TRACE"', "log_level = 10", "evil = 1",
                'sync_after_change = "sometimes"', "sync_after_change = 1",
                "sync_every = -1", "sync_every = 1441", "sync_every = true",
                "sync_every = 2.5"):
        path.write_text("[preferences]\n%s\n" % bad)
        with pytest.raises(ConfigError):
            load_preferences(path)
    path.write_text("preferences = 3\n")
    with pytest.raises(ConfigError):
        load_preferences(path)


def test_delayed_sending(tmp_path, env, monkeypatch, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        assert run("init", secrets=secrets) == 0
        assert run("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
                   "--port", str(server.srv.port), "--email", "ada@x.org",
                   "--smtp-host", "127.0.0.1", "--smtp-port", str(server.smtp.port),
                   "--smtp-security", "tls", secrets=secrets) == 0
        lines.clear()
        assert run("settings", secrets=secrets) == 0
        assert lines == ["delay_send = false", "send_delay = 60", "log_level = INFO",
                         "sync_after_change = changed", "sync_every = 10"]
        assert run("settings", "--delay-send", secrets=secrets) == 0
        assert run("settings", "--send-delay", "-3", secrets=secrets) == 1
        assert "send delay" in capsys.readouterr().err

        # the preference holds every new message for 60 s
        lines.clear()
        assert run("compose", "--to", "bob@x.org", "-m", "held", secrets=secrets) == 0
        assert "held for 1 min" in lines[0]
        # one message opts out with --delay 0
        assert run("compose", "--to", "cy@x.org", "--subject", "urgent", "-m", "now",
                   "--delay", "0", secrets=secrets) == 0
        assert run("compose", "--to", "x@x.org", "-m", "z", "--delay", "999999999",
                   secrets=secrets) == 1
        lines.clear()
        assert run("outbox", secrets=secrets) == 0
        assert lines[0].startswith("#1  held") and "can go out in " in lines[0]
        assert lines[1].startswith("#2  queued")
        lines.clear()
        assert run("sync", secrets=secrets) == 0
        assert any("sent 1 message" in l for l in lines)
        assert any("1 message(s) held" in l for l in lines)
        assert [m[1] for m in server.smtp.messages] == [["cy@x.org"]]

        # release the held one now
        assert run("outbox", "send-now", "1", secrets=secrets) == 0
        assert run("sync", secrets=secrets) == 0
        assert [m[1] for m in server.smtp.messages] == [["cy@x.org"], ["bob@x.org"]]

        # a held message can be cancelled before it goes out
        assert run("compose", "--to", "dee@x.org", "-m", "oops", "--delay", "600",
                   secrets=secrets) == 0
        lines.clear()
        assert run("outbox", secrets=secrets) == 0
        oid = lines[0].split()[0].lstrip("#")
        assert run("outbox", "delete", oid, secrets=secrets) == 0
        assert run("sync", secrets=secrets) == 0
        assert len(server.smtp.messages) == 2
        assert run("settings", "--no-delay-send", "--send-delay", "30",
                   secrets=secrets) == 0
        lines.clear()
        assert run("settings", secrets=secrets) == 0
        assert lines[:3] == ["delay_send = false", "send_delay = 30",
                             "log_level = INFO"]


class FakeBackend:
    def __init__(self, broken=False):
        self.broken, self.d = broken, {}

    def _check(self):
        if self.broken:
            raise RuntimeError("No such object path '/modules/kwalletd'")

    def get_password(self, service, key):
        self._check()
        return self.d.get((service, key))

    def set_password(self, service, key, value):
        self._check()
        self.d[(service, key)] = value

    def delete_password(self, service, key):
        self._check()
        del self.d[(service, key)]


class FakeChain:
    def __init__(self, *backends):
        self.backends = list(backends)


def test_keyring_skips_a_broken_backend():
    # Plasma 6: the legacy KWallet4 backend raises on every call.
    good, broken = FakeBackend(), FakeBackend(broken=True)
    store = KeyringStore(FakeChain(broken, good))
    assert store.get("archive") is None
    store.set("archive", "pw")
    assert good.d == {("cyletter", "archive"): "pw"}
    assert store.get("archive") == "pw"
    store.delete("archive")
    assert store.get("archive") is None


def test_keyring_unavailable_when_every_backend_fails():
    store = KeyringStore(FakeChain(FakeBackend(broken=True)))
    with pytest.raises(SecretError):
        store.get("archive")
    with pytest.raises(SecretError):
        store.set("archive", "pw")
    store.delete("archive")


def test_keyring_reads_a_secret_stored_under_the_old_name():
    backend = FakeBackend()
    backend.d[("espedy", "imap:a")] = "pw"
    store = KeyringStore(FakeChain(backend))
    assert store.get("imap:a") == "pw"
    assert backend.d[("cyletter", "imap:a")] == "pw"  # copied over
    store.set("imap:a", "new")
    assert store.get("imap:a") == "new"  # the new name wins
    store.delete("imap:a")
    assert store.get("imap:a") is None  # the old entry does not come back
    assert backend.d == {}


def test_keyring_asks_a_broken_backend_only_once():
    class Counting(FakeBackend):
        calls = 0

        def _check(self):
            self.calls += 1
            super()._check()

    broken = Counting(broken=True)
    store = KeyringStore(FakeChain(broken, FakeBackend()))
    store.get("archive")
    calls = broken.calls
    store.get("archive")
    store.set("archive", "pw")
    assert broken.calls == calls


def test_one_failing_account_does_not_stop_the_others(env, monkeypatch, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    assert run("init", secrets=secrets) == 0
    for name in ("down", "up"):
        assert run("account", "add", name, "--host", "127.0.0.1", "--user", name,
                   "--port", "1", secrets=secrets) == 0
    synced = []

    async def sync_one(self, arch, acc, quick=False):
        if acc.name == "down":
            raise ConnectionRefusedError("nobody home")
        synced.append(acc.name)
    monkeypatch.setattr(cli.App, "_sync_one", sync_one)
    lines.clear()
    assert run("sync", secrets=secrets) != 0        # the failure is still reported
    assert synced == ["up"]
    assert any("[down] sync failed" in l for l in lines)


def test_account_added_again_keeps_its_archive_row(env):
    run, lines, home = env
    secrets = MemoryStore()
    assert run("init", secrets=secrets) == 0
    add = ("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
           "--port", "1")
    assert run(*add, secrets=secrets) == 0
    (home / "config.toml").write_text("")           # removed by hand
    assert run(*add, secrets=secrets) == 0
    from cyletter.core.store import Archive
    with Archive.open(next(home.rglob("*.cyletter")), "archive-pw") as arch:
        assert [n for _i, n, _k in arch.accounts()].count("home") == 1


def test_fetch_older_takes_an_int_as_a_folder_id_only(env):
    """The GUI passes a folder id; a folder named like that number in an
    earlier account must not be picked instead."""
    run, lines, home = env
    assert run("init", secrets=MemoryStore()) == 0
    app = cli.App(Paths.default(), MemoryStore(), out=lines.append)
    with app.open_archive() as arch:
        local = arch.add_account("first", "local")
        server = arch.add_account("srv", "imap")
        target = arch.add_folder(server, "INBOX", remote_name="INBOX")
        arch.add_folder(local, str(target))     # its name is the other's id
    # by id it is the server folder (nothing older there, so no connection);
    # matched as a name it would be "... is a local folder"
    assert asyncio.run(app.fetch_older(target)) == 0
    with pytest.raises(cli.CliError, match="local folder"):
        asyncio.run(app.fetch_older(str(target)))


def test_sync_settings_and_quick_sync(tmp_path, env, monkeypatch):
    run, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        server.srv.box("Other")
        server.deliver("INBOX", MAIL)
        assert run("init", secrets=secrets) == 0
        assert run("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
                   "--port", str(server.srv.port), secrets=secrets) == 0
        assert run("settings", "--sync-after-change", "all", "--sync-every", "0",
                   secrets=secrets) == 0
        assert lines[-2:] == ["sync_after_change = all", "sync_every = 0"]
        assert run("settings", "--sync-every", "5000", secrets=secrets) == 1
        assert run("sync", secrets=secrets) == 0

        # nothing queued: a quick sync does not even connect
        del server.srv.log[:]
        lines.clear()
        assert run("sync", "--quick", secrets=secrets) == 0
        assert server.srv.log == [] and lines == []

        # a queued change: pushed, and only its folder (the inbox) is pulled
        assert run("flag", "1", secrets=secrets) == 0
        server.deliver("Other", MAIL)
        server.deliver("INBOX", MAIL)
        lines.clear()
        assert run("sync", "--quick", secrets=secrets) == 0
        selected = [l.split()[2].strip('"') for l in server.srv.log if " SELECT " in l]
        assert set(selected) == {"INBOX"}, selected
        assert any("pushed 1 change" in l for l in lines)
        assert any(l.split()[:2] == ["INBOX", "+1"] for l in lines), lines
        assert not any(l.split()[:1] == ["Other"] for l in lines)
        # the full sync still brings the rest
        lines.clear()
        assert run("sync", secrets=secrets) == 0
        assert any(l.split()[:2] == ["Other", "+1"] for l in lines), lines


def test_cli_says_what_is_wrong_or_empty(tmp_path, env, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    assert run("init", secrets=secrets) == 0
    app = cli.App(Paths.default(), secrets, out=lines.append)
    with app.open_archive() as arch:
        acc = arch.add_account("srv", "imap")
        arch.add_folder(acc, "INBOX", remote_name="INBOX")
        arch.add_folder(acc, "Work", remote_name="Work")
        arch.add_folder(acc, "work", remote_name="work")
    lines.clear()
    assert run("list", "inbox", secrets=secrets) == 0       # one match ignoring case
    assert run("list", "WORK", secrets=secrets) == 1        # two: not guessed
    assert "cyletter folders" in capsys.readouterr().err
    assert run("outbox", "send-now", secrets=secrets) == 1
    assert "needs the number" in capsys.readouterr().err
    for command, said in ((("outbox",), "the outbox is empty"),
                          (("search", "wumpus"), "no messages match"),
                          (("local", "list"), "no local archives")):
        lines.clear()
        assert run(*command, secrets=secrets) == 0
        assert said in lines[0], lines
    assert run("local", "inspect", str(tmp_path / "missing.cyletter"),
               secrets=secrets) == 1
    assert "no such archive file" in capsys.readouterr().err
    with pytest.raises(SystemExit) as stop:
        run("--version")
    assert stop.value.code == 0 and "cyletter 0." in capsys.readouterr().out


def test_no_terminal_for_a_prompt_is_a_clear_error(env, monkeypatch, capsys):
    run, lines, home = env
    monkeypatch.delenv("CYLETTER_PASSPHRASE")

    def no_terminal(_text):
        raise EOFError
    assert cli.main(["init"], paths=Paths.default(), secrets=MemoryStore(),
                    prompt=no_terminal, out=lines.append) == 1
    err = capsys.readouterr().err
    assert "no terminal" in err and "CYLETTER_PASSPHRASE" in err
    assert "internal error" not in err


def test_connection_errors_are_explained(env, capsys):
    import socket
    import ssl
    explain = cli.explain_connection_error
    assert "cannot find the server imap.x.org" in explain(
        socket.gaierror(-5, "No address associated with hostname"), "imap.x.org")
    assert "refused" in explain(ConnectionRefusedError(111, "refused"), "h")
    assert "did not answer" in explain(TimeoutError(), "h")
    cert = ssl.SSLCertVerificationError(1, "certificate verify failed")
    cert.verify_message = "self-signed certificate"
    said = explain(cert, "mail.x.org")
    assert "did not prove its identity (self-signed certificate)" in said
    assert "sent no password" in said and "CYLETTER_CAFILE" in said
    assert explain(ValueError("x"), "h") is None
    # end to end: nobody listens on port 1
    run, lines, home = env
    secrets = MemoryStore()
    assert run("init", secrets=secrets) == 0
    assert run("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
               "--port", "1", secrets=secrets) == 0
    capsys.readouterr()
    assert run("sync", secrets=secrets) == 1
    err = capsys.readouterr().err
    assert "account home: the server 127.0.0.1 refused the connection" in err
    assert "Errno" not in err


def test_account_password_edit_and_remove(tmp_path, env, monkeypatch, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        server.deliver("INBOX", MAIL)
        assert run("init", secrets=secrets) == 0
        assert run("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
                   "--port", str(server.srv.port), secrets=secrets) == 0
        assert run("sync", secrets=secrets) == 0

        # a new password is tried on the server before it is stored
        monkeypatch.setenv("CYLETTER_IMAP_PASSWORD", "typo")
        assert run("account", "password", "home", secrets=secrets) == 1
        assert "refused this password" in capsys.readouterr().err
        assert secrets.get("imap:home") == "secret"
        server.srv.users["ada"] = "new-pw"              # changed on the server
        assert run("sync", secrets=secrets) == 1
        assert "cyletter account password home" in capsys.readouterr().err
        monkeypatch.setenv("CYLETTER_IMAP_PASSWORD", "new-pw")
        assert run("account", "password", "home", secrets=secrets) == 0
        assert secrets.get("imap:home") == "new-pw"
        assert run("sync", secrets=secrets) == 0
        assert run("account", "password", "nobody", secrets=secrets) == 1
        monkeypatch.setenv("CYLETTER_IMAP_PASSWORD", "unchecked")
        assert run("account", "password", "home", "--no-check", secrets=secrets) == 0
        assert secrets.get("imap:home") == "unchecked"
        secrets.set("imap:home", "new-pw")

        # edit: only what is given changes, and the result is validated
        assert run("account", "edit", "home", "--email", "ada@x.org",
                   "--display-name", "Ada L", "--smtp-host", "127.0.0.1",
                   "--smtp-port", str(server.smtp.port), "--smtp-security", "tls",
                   secrets=secrets) == 0
        (acc,) = load_accounts(home / "config.toml")
        assert (acc.email, acc.display_name, acc.smtp_host) == \
            ("ada@x.org", "Ada L", "127.0.0.1")
        assert (acc.host, acc.username, acc.port) == ("127.0.0.1", "ada", server.srv.port)
        assert run("account", "edit", "home", secrets=secrets) == 1     # nothing given
        assert run("account", "edit", "home", "--port", "0", secrets=secrets) == 1
        assert run("account", "edit", "home", "--security", "none",
                   secrets=secrets) == 1                # needs --allow-insecure
        assert run("account", "edit", "nobody", "--port", "1", secrets=secrets) == 1
        assert load_accounts(home / "config.toml") == [acc]

        # adding an account tries the sending server too; a new password is
        # decided by the server that holds the mail alone
        app = cli.App(Paths.default(), secrets, out=lines.append)
        with pytest.raises(cli.CliError, match="sending does not"):
            asyncio.run(app.check_account(acc, "new-pw"))   # SMTP wants "secret"
        server.smtp.users["ada"] = "new-pw"
        assert asyncio.run(app.check_account(acc, "new-pw"))
        del server.smtp.users["ada"]
        monkeypatch.setenv("CYLETTER_IMAP_PASSWORD", "new-pw")
        assert run("account", "password", "home", secrets=secrets) == 0

        # remove: unsent mail is not thrown away silently
        assert run("compose", "--to", "bob@x.org", "-m", "hi", "--delay", "600",
                   secrets=secrets) == 0
        capsys.readouterr()
        assert run("account", "remove", "home", secrets=secrets) == 1
        assert "wait in the outbox" in capsys.readouterr().err
        assert load_accounts(home / "config.toml") == [acc]
        lines.clear()
        assert run("account", "remove", "home", "--force", secrets=secrets) == 0
        assert any("1 unsent message" in l for l in lines), lines
        assert load_accounts(home / "config.toml") == []
        assert secrets.get("imap:home") is None
        from cyletter.core.store import Archive
        with Archive.open(next(home.rglob("*.cyletter")), "archive-pw") as arch:
            assert arch.find_account("home") is None and arch.outbox_items() == []
        assert len(server.srv.boxes["INBOX"].msgs) == 1     # the server keeps its mail
        assert run("account", "remove", "home", secrets=secrets) == 1


def test_window_syncs_reuse_the_imap_connection(tmp_path, env, monkeypatch):
    """The window syncs after every action; on one long-lived loop the
    connection of an account is kept instead of signing in each time."""
    from cyletter.app.viewmodel import LoopThread
    run, lines, home = env
    secrets = MemoryStore()
    with ServerThread(tmp_path) as server:
        monkeypatch.setenv("CYLETTER_CAFILE", str(server.cafile))
        server.deliver("INBOX", MAIL)
        assert run("init", secrets=secrets) == 0
        assert run("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
                   "--port", str(server.srv.port), secrets=secrets) == 0

        def logins():
            return sum(" LOGIN " in l for l in server.srv.log)
        # the command line connects and logs out every time, as before
        assert run("sync", secrets=secrets) == 0 and run("sync", secrets=secrets) == 0
        assert logins() == 2
        del server.srv.log[:]

        app = cli.App(Paths.default(), secrets, out=lines.append)
        app.keep_connections = True
        loop = LoopThread()
        try:
            for _ in range(3):
                loop.run(app.sync(), 20)
            assert logins() == 1                    # one sign-in for three syncs
            assert sum(" NOOP" in l for l in server.srv.log) == 2   # asked if alive

            # the server drops the connection while it is kept: noticed, replaced
            def drop():
                for w in list(server.srv.writers):
                    w.close()
            server.loop.call_soon_threadsafe(drop)
            import time as _time
            _time.sleep(0.2)
            server.deliver("INBOX", MAIL)
            lines.clear()
            loop.run(app.sync(), 20)
            assert logins() == 2 and any("+1" in l for l in lines), lines

            # it dies in the middle of a sync: the sync is done again once
            real = cli.sync_account
            failed = []

            async def dies_once(arch, acc_id, client, **kw):
                if client.reused and not failed:
                    failed.append(1)
                    raise ConnectionResetError("gone")
                return await real(arch, acc_id, client, **kw)
            monkeypatch.setattr(cli, "sync_account", dies_once)
            loop.run(app.sync(), 20)
            assert failed == [1] and logins() == 3
            monkeypatch.setattr(cli, "sync_account", real)

            # a connection kept too long is not trusted
            monkeypatch.setattr(cli.App, "KEEP_SECONDS", 0)
            loop.run(app.sync(), 20)
            assert logins() == 4
            monkeypatch.setattr(cli.App, "KEEP_SECONDS", 240)

            # a failed sync never leaves its connection behind
            async def broken(arch, acc_id, client, **kw):
                raise cli.CliError("boom")
            monkeypatch.setattr(cli, "sync_account", broken)
            with pytest.raises(cli.CliError):
                loop.run(app.sync(), 20)
            assert app._kept == {}
            monkeypatch.setattr(cli, "sync_account", real)

            loop.run(app.sync(), 20)
            before = sum(" LOGOUT" in l for l in server.srv.log)
            loop.run(app.close_connections(), 20)
            assert app._kept == {}
            assert sum(" LOGOUT" in l for l in server.srv.log) == before + 1
        finally:
            loop.close()


def test_one_sync_of_a_profile_at_a_time(env, capsys):
    """Two senders of one outbox could deliver a message twice."""
    import fcntl
    import os
    run, lines, home = env
    secrets = MemoryStore()
    assert run("init", secrets=secrets) == 0
    assert run("account", "add", "home", "--host", "127.0.0.1", "--user", "ada",
               "--port", "1", secrets=secrets) == 0
    lock = str(next(home.rglob("*.cyletter"))) + ".lock"
    fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)                  # "another cyletter" syncs
    try:
        capsys.readouterr()
        assert run("sync", secrets=secrets) == 1
        assert "another cyletter is syncing" in capsys.readouterr().err
    finally:
        os.close(fd)
    assert run("sync", secrets=secrets) == 1        # free again: now it tries
    assert "refused the connection" in capsys.readouterr().err
    assert oct(os.stat(lock).st_mode & 0o777) == "0o600"


def test_outbox_delete_refuses_what_is_out_or_going_out(env, capsys):
    run, lines, home = env
    secrets = MemoryStore()
    assert run("init", secrets=secrets) == 0
    app = cli.App(Paths.default(), secrets, out=lines.append)
    with app.open_archive() as arch:
        acc = arch.add_account("home", "imap")
        ids = [arch.queue_outgoing(acc, "me@x.org", ["a@x.org"], b"x", "s")
               for _ in range(3)]
        assert arch.outbox_claim(ids[0], 9e9)
        arch.outbox_update(ids[1], state="sent")
    capsys.readouterr()
    assert run("outbox", "delete", str(ids[0]), secrets=secrets) == 1
    assert "being sent right now" in capsys.readouterr().err
    assert run("outbox", "delete", str(ids[1]), secrets=secrets) == 1
    assert "sent already" in capsys.readouterr().err
    assert run("outbox", "delete", str(ids[2]), secrets=secrets) == 0
    with app.open_archive() as arch:
        assert sorted(i["state"] for i in arch.outbox_items()) == ["sending", "sent"]
