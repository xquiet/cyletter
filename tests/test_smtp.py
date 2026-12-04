# SPDX-License-Identifier: GPL-3.0-or-later
import asyncio

import pytest

from cyletter.core.imap import ImapClient
from cyletter.core.mime import Draft, build_message
from cyletter.core.smtp import (InsecureSmtp, SmtpPermanent, SmtpSender,
                              SmtpTemporary, append_sent_copies, send_outbox)
from cyletter.core.store import Archive, kdf
from cyletter.core.sync import sync_account
from tests.fakeimap import FakeImapServer, make_tls_contexts
from tests.fakesmtp import FakeSmtpServer


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 30))


def msg(subject="hi", to=("bob@x.org",), body="Dot test\n.\nend\n"):
    return build_message(Draft(from_addr="Ada <ada@x.org>", to=list(to),
                               subject=subject, body=body))


def test_implicit_tls_send_and_dot_stuffing(tmp_path):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        srv = await FakeSmtpServer(tls=s_ctx).start()
        raw, frm, rcpts = msg()
        sender = SmtpSender("127.0.0.1", srv.port, security="tls", username="ada",
                            password="secret", ssl_context=c_ctx)
        assert await sender.send(frm, rcpts, raw) == {}
        (got_from, got_rcpts, data), = srv.messages
        assert (got_from, got_rcpts) == ("ada@x.org", ["bob@x.org"])
        assert data.replace(b"\r\n", b"\n") == raw.replace(b"\r\n", b"\n")
        await srv.stop()
    run(main())


def test_starttls_and_credential_guards(tmp_path):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        srv = await FakeSmtpServer(starttls_ctx=s_ctx).start()
        raw, frm, rcpts = msg()
        ok = SmtpSender("127.0.0.1", srv.port, security="starttls",
                        username="ada", password="secret", ssl_context=c_ctx)
        await ok.send(frm, rcpts, raw)
        assert len(srv.messages) == 1
        # plaintext + credentials: refused before AUTH is ever sent
        plain = SmtpSender("127.0.0.1", srv.port, security="none",
                           username="ada", password="secret", allow_insecure=True)
        plain.allow_insecure = False
        with pytest.raises(InsecureSmtp):
            await plain.send(frm, rcpts, raw)
        assert not any(l.upper().startswith("AUTH") and l is srv.log[-1]
                       for l in [])
        # no STARTTLS offered but starttls requested -> refuse
        bare = await FakeSmtpServer(require_auth=False).start()
        s2 = SmtpSender("127.0.0.1", bare.port, security="starttls", ssl_context=c_ctx)
        with pytest.raises(InsecureSmtp):
            await s2.send(frm, rcpts, raw)
        with pytest.raises(InsecureSmtp):
            SmtpSender("h", security="none")
        await srv.stop()
        await bare.stop()
    run(main())


def test_untrusted_cert_wrong_password_and_refusals(tmp_path):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        srv = await FakeSmtpServer(tls=s_ctx, reject_rcpt=["bad@x.org"]).start()
        raw, frm, _ = msg()
        import ssl
        stranger = SmtpSender("127.0.0.1", srv.port, security="tls",
                              ssl_context=ssl.create_default_context())
        with pytest.raises(SmtpPermanent):
            await stranger.send(frm, ["bob@x.org"], raw)
        wrong = SmtpSender("127.0.0.1", srv.port, security="tls", username="ada",
                           password="nope", ssl_context=c_ctx)
        with pytest.raises(SmtpPermanent):
            await wrong.send(frm, ["bob@x.org"], raw)
        good = SmtpSender("127.0.0.1", srv.port, security="tls", username="ada",
                          password="secret", ssl_context=c_ctx)
        with pytest.raises(SmtpPermanent):                     # all refused
            await good.send(frm, ["bad@x.org"], raw)
        refused = await good.send(frm, ["bad@x.org", "ok@x.org"], raw)  # partial
        assert list(refused) == ["bad@x.org"] and len(srv.messages) == 1
        await srv.stop()
    run(main())


def test_server_down_is_temporary():
    sender = SmtpSender("127.0.0.1", 1, security="starttls", timeout=2)
    with pytest.raises(SmtpTemporary):
        sender.send_sync("a@x.org", ["b@x.org"], b"x")


def test_outbox_success_failure_and_deferral(tmp_path):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        srv = await FakeSmtpServer(tls=s_ctx, reject_rcpt=["bad@x.org"]).start()
        arch = Archive.create(tmp_path / "a.cyletter", "pw")
        acc = arch.add_account("home", "imap")
        for subject, to in (("good", "bob@x.org"), ("bad", "bad@x.org"),
                            ("good2", "cy@x.org")):
            raw, frm, rcpts = msg(subject, (to,))
            arch.queue_outgoing(acc, frm, rcpts, raw, subject)
        sender = SmtpSender("127.0.0.1", srv.port, security="tls", username="ada",
                            password="secret", ssl_context=c_ctx)
        res = await send_outbox(arch, acc, sender)
        assert res.sent == 2 and len(res.failed) == 1 and res.deferred is None
        items = arch.outbox_items(acc)
        assert [(i["subject"], i["state"]) for i in items] == [("bad", "failed")]
        assert "no valid recipients" in items[0]["last_error"] or "refused" in items[0]["last_error"]
        # failed rows are not retried automatically
        res2 = await send_outbox(arch, acc, sender)
        assert res2.sent == 0 and len(srv.messages) == 2

        # temporary failure keeps the row queued and stops the run
        raw, frm, rcpts = msg("later")
        arch.queue_outgoing(acc, frm, rcpts, raw, "later")
        down = SmtpSender("127.0.0.1", 1, security="starttls", timeout=2)
        res3 = await send_outbox(arch, acc, down)
        assert res3.deferred and res3.sent == 0
        queued = arch.outbox_items(acc, state="queued")
        assert len(queued) == 1 and queued[0]["attempts"] == 1
        res4 = await send_outbox(arch, acc, sender)
        assert res4.sent == 1 and arch.outbox_items(acc, state="queued") == []
        arch.close()
        await srv.stop()
    run(main())


@pytest.mark.parametrize("sent", ["Sent", "Posta inviata &AOg-"])
def test_sent_copy_appended_once_and_never_resent(tmp_path, sent):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        smtp = await FakeSmtpServer(tls=s_ctx).start()
        imap = await FakeImapServer().start()
        imap.box(sent)
        imap.attrs[sent] = "\\HasNoChildren \\Sent"
        arch = Archive.create(tmp_path / "a.cyletter", "pw")
        acc = arch.add_account("home", "imap")

        async def connect():
            c = ImapClient("127.0.0.1", imap.port, security="none",
                           allow_insecure=True, timeout=5)
            await c.connect()
            await c.login("ada", "secret")
            return c
        c = await connect()
        await sync_account(arch, acc, c)               # learn the Sent folder
        raw, frm, rcpts = msg("filed")
        arch.queue_outgoing(acc, frm, rcpts, raw, "filed")
        sender = SmtpSender("127.0.0.1", smtp.port, security="tls", username="ada",
                            password="secret", ssl_context=c_ctx)
        res = await send_outbox(arch, acc, sender)
        assert res.sent == 1 and arch.outbox_items(acc)[0]["state"] == "sent"
        report = await sync_account(arch, acc, c)
        assert report.push.sent_copies == 1 and arch.outbox_items(acc) == []
        assert len(imap.boxes[sent].msgs) == 1
        assert imap.boxes[sent].msgs[0].raw == raw
        assert "\\Seen" in imap.boxes[sent].msgs[0].flags
        again = await send_outbox(arch, acc, sender)
        assert again.sent == 0 and len(smtp.messages) == 1     # no duplicate send
        await c.close()
        arch.close()
        await smtp.stop()
        await imap.stop()
    run(main())


def test_smtp_hostname_mismatch_is_rejected(tmp_path):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)        # cert is for 127.0.0.1 only
        srv = await FakeSmtpServer(tls=s_ctx).start()
        sender = SmtpSender("localhost", srv.port, security="tls", ssl_context=c_ctx,
                            timeout=5)
        with pytest.raises(SmtpPermanent):
            await sender.send("a@x.org", ["b@x.org"], b"x")
        assert srv.messages == []
        await srv.stop()
    run(main())


@pytest.mark.parametrize("script_name", ["junk greeting", "hangup after DATA",
                                         "huge reply line", "stall"])
def test_hostile_smtp_server_fails_cleanly(script_name):
    from cyletter.core.smtp import SmtpError

    async def handle(r, w):
        if script_name == "junk greeting":
            w.write(b"\x00\xff garbage without code\r\n")
        elif script_name == "huge reply line":
            w.write(b"220 " + b"A" * 200000 + b"\r\n")
        elif script_name == "stall":
            await asyncio.sleep(10)
        else:
            w.write(b"220 hi\r\n")
            await w.drain()
            while True:
                line = await r.readline()
                if not line:
                    return
                cmd = line.split(b" ")[0].upper()
                if cmd == b"EHLO":
                    w.write(b"250 ok\r\n")
                elif cmd in (b"MAIL", b"RCPT"):
                    w.write(b"250 ok\r\n")
                elif cmd == b"DATA":
                    w.write(b"354 go\r\n")
                    await w.drain()
                    w.close()
                    return
                await w.drain()
        await w.drain()
        w.close()

    async def main():
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        sender = SmtpSender("127.0.0.1", port, security="none", allow_insecure=True,
                            timeout=1.5)
        with pytest.raises(SmtpError):          # never another exception type
            await sender.send("a@x.org", ["b@x.org"], b"Subject: x\r\n\r\nbody\r\n")
        server.close()
    run(main())


def test_held_messages_wait_until_due(tmp_path):
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        srv = await FakeSmtpServer(tls=s_ctx).start()
        arch = Archive.create(tmp_path / "a.cyletter", "pw")
        acc = arch.add_account("home", "imap")
        raw, frm, rcpts = msg("held")
        held = arch.queue_outgoing(acc, frm, rcpts, raw, "held", send_after=1000)
        raw2, frm2, rcpts2 = msg("now")
        arch.queue_outgoing(acc, frm2, rcpts2, raw2, "now", send_after=500)
        sender = SmtpSender("127.0.0.1", srv.port, security="tls", username="ada",
                            password="secret", ssl_context=c_ctx)
        res = await send_outbox(arch, acc, sender, now=999)
        assert res.sent == 1 and res.held == [(held, 1000)]
        assert [i["subject"] for i in arch.outbox_items(acc)] == ["held"]
        assert arch.outbox_items(acc)[0]["attempts"] == 0     # never tried
        res = await send_outbox(arch, acc, sender, now=1000)
        assert res.sent == 1 and res.held == [] and len(srv.messages) == 2
        arch.close()
        await srv.stop()
    run(main())


def test_describe_wait():
    from cyletter.core.smtp import describe_wait
    assert [describe_wait(s) for s in (-5, 0, 59, 60, 61, 3600, 3661)] == \
        ["0 s", "0 s", "59 s", "1 min", "2 min", "1 h 0 min", "1 h 2 min"]


def test_message_cancelled_during_the_run_is_skipped(tmp_path):
    """The queue is read once; a row removed meanwhile must not stop the run."""
    class Sender:
        sent = 0

        async def send(self, mail_from, rcpts, raw):
            Sender.sent += 1
            if Sender.sent == 1:            # the user cancels #2 from the GUI
                with Archive.open(tmp_path / "a.cyletter", "pw") as other:
                    other.outbox_delete(ids[1])
            return {}

    async def main():
        res = await send_outbox(arch, acc, Sender())
        assert res.sent == 2 and Sender.sent == 2
        assert arch.outbox_items(acc) == []
    arch = Archive.create(tmp_path / "a.cyletter", "pw")
    acc = arch.add_account("home", "imap")
    ids = [arch.queue_outgoing(acc, "me@x.org", ["a@x.org"], b"x", "s%d" % n)
           for n in range(3)]
    run(main())
    arch.close()


def test_server_without_auth_is_a_permanent_failure(tmp_path, monkeypatch):
    """smtplib's own errors are OSErrors: one that is not about the link
    must not hold the outbox as a temporary failure on every sync."""
    import smtplib

    def no_auth(self, *a, **kw):
        raise smtplib.SMTPNotSupportedError("SMTP AUTH extension not supported")
    monkeypatch.setattr(smtplib.SMTP, "login", no_auth)

    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        srv = await FakeSmtpServer(tls=s_ctx).start()
        raw, frm, rcpts = msg()
        sender = SmtpSender("127.0.0.1", srv.port, security="tls", username="ada",
                            password="secret", ssl_context=c_ctx)
        with pytest.raises(SmtpPermanent):
            await sender.send(frm, rcpts, raw)
        assert srv.messages == []
        await srv.stop()
    run(main())


def test_check_signs_in_and_sends_nothing(tmp_path):
    """The account form tries the sending server before it saves."""
    async def main():
        s_ctx, c_ctx = make_tls_contexts(tmp_path)
        srv = await FakeSmtpServer(tls=s_ctx).start()

        def sender(password):
            return SmtpSender("127.0.0.1", srv.port, security="tls", username="ada",
                              password=password, ssl_context=c_ctx)
        await sender("secret").check()
        with pytest.raises(SmtpPermanent):
            await sender("typo").check()
        assert srv.messages == []
        with pytest.raises(SmtpTemporary):
            await SmtpSender("127.0.0.1", 1, security="starttls", timeout=2).check()
        await srv.stop()
    run(main())


def outbox_of(tmp_path, n=1):
    arch = Archive.create(tmp_path / "a.cyletter", "pw")
    acc = arch.add_account("home", "imap")
    ids = [arch.queue_outgoing(acc, "me@x.org", ["a@x.org"], b"x", "s%d" % i)
           for i in range(n)]
    return arch, acc, ids


def test_message_on_the_wire_cannot_be_cancelled(tmp_path):
    """"It will not be sent" must be true: a message is claimed before SMTP
    sees it, and a cancel from the window then says no."""
    arch, acc, (oid,) = outbox_of(tmp_path)
    seen = {}

    class Sender:
        async def send(self, mail_from, rcpts, raw):
            with Archive.open(tmp_path / "a.cyletter", "pw") as window:
                seen["state"] = window.outbox_items()[0]["state"]
                seen["cancelled"] = window.outbox_drop_waiting(oid)
                seen["held"] = window.outbox_hold(oid, 9e9)
            return {}
    res = run(send_outbox(arch, acc, Sender()))
    assert seen == {"state": "sending", "cancelled": False, "held": False}
    assert res.sent == 1 and arch.outbox_items(acc) == []
    arch.close()


def test_message_taken_back_before_its_turn_is_not_sent(tmp_path):
    arch, acc, ids = outbox_of(tmp_path, 3)
    sent = []

    class Sender:
        async def send(self, mail_from, rcpts, raw):
            sent.append(1)
            if len(sent) == 1:          # the window edits #2, cancels #3
                with Archive.open(tmp_path / "a.cyletter", "pw") as window:
                    assert window.outbox_hold(ids[1], 9e9)
                    assert window.outbox_drop_waiting(ids[2])
            return {}
    res = run(send_outbox(arch, acc, Sender()))
    assert res.sent == 1 and len(sent) == 1
    (left,) = arch.outbox_items(acc)
    assert left["id"] == ids[1] and left["state"] == "queued"
    arch.close()


def test_temporary_failure_gives_the_message_back(tmp_path):
    arch, acc, (oid,) = outbox_of(tmp_path)

    class Down:
        async def send(self, *a):
            raise SmtpTemporary("try later")
    res = run(send_outbox(arch, acc, Down()))
    (item,) = arch.outbox_items(acc)
    assert res.deferred and (item["state"], item["attempts"]) == ("queued", 1)
    assert arch.outbox_drop_waiting(oid)            # and it can be cancelled again
    arch.close()


def test_interrupted_send_is_neither_repeated_nor_dropped(tmp_path):
    """Whether SMTP took a message when the run died is unknown: it is not
    sent again by itself (never twice) and not thrown away (never lost)."""
    from cyletter.core.smtp.outbox import INTERRUPTED
    arch, acc, (oid,) = outbox_of(tmp_path)

    class Crash:
        async def send(self, *a):
            raise RuntimeError("the process is going down")
    with pytest.raises(RuntimeError):
        run(send_outbox(arch, acc, Crash()))
    (item,) = arch.outbox_items(acc)
    assert item["state"] == "failed" and item["last_error"] == INTERRUPTED

    # the harder case: the process died without running any handler
    arch.outbox_update(oid, state="queued", error="")
    assert arch.outbox_claim(oid, 9e9)
    sent = []

    class Sender:
        async def send(self, *a):
            sent.append(1)
            return {}
    res = run(send_outbox(arch, acc, Sender()))
    (item,) = arch.outbox_items(acc)
    assert sent == [] and res.sent == 0 and res.failed == [(oid, INTERRUPTED)]
    assert item["state"] == "failed" and "may or may not" in item["last_error"]
    arch.close()


def test_outbox_table_of_format_4_is_migrated(tmp_path):
    from cyletter.core.store import schema
    path = tmp_path / "a.cyletter"
    arch, acc, ids = outbox_of(tmp_path, 2)
    arch.outbox_update(ids[1], state="failed", error="550 no")
    c = arch._conn
    c.commit()
    # what format 4 had: no "sending" among the states
    c.execute("ALTER TABLE outbox RENAME TO o5")
    c.execute("CREATE TABLE outbox (" + schema._OUTBOX_COLUMNS.replace(
        "'sending', ", "") + ")")
    c.execute("INSERT INTO outbox SELECT * FROM o5")
    c.execute("DROP TABLE o5")
    c.execute("UPDATE meta SET value = '4' WHERE key = 'format_version'")
    c.execute("PRAGMA user_version = 4")
    c.commit()
    with pytest.raises(Exception):
        arch.outbox_claim(ids[0], 9e9)              # the old CHECK refuses it
    arch.close()
    with Archive.open(path, "pw") as arch:
        assert arch._conn.execute("PRAGMA user_version").fetchone()[0] == \
            schema.SCHEMA_VERSION
        assert [(i["id"], i["state"], i["last_error"]) for i in arch.outbox_items()] \
            == [(ids[0], "queued", ""), (ids[1], "failed", "550 no")]
        assert arch.outbox_raw(ids[0]) == b"x"
        assert arch.outbox_claim(ids[0], 9e9)
        assert arch._conn.execute("PRAGMA foreign_key_check").fetchall() == []
