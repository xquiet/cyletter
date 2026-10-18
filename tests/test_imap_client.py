# SPDX-License-Identifier: GPL-3.0-or-later
import asyncio

import pytest

from espedy.core.imap import (ImapClient, ImapCommandError, ImapError,
                              InsecureConnection)
from tests.fakeimap import FakeImapServer, make_tls_contexts

M1 = b"From: a@x.org\r\nSubject: one\r\n\r\nbody one\r\n"
M2 = b"From: b@x.org\r\nSubject: two\r\n\r\nbody two\r\n"


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 20))


def with_server(**kw):
    """Decorator-ish helper: run coroutine fn(srv, make_client) against a server."""
    def deco(fn):
        def test(tmp_path):
            async def main():
                tls = None
                ctxs = None
                if kw.get("mode") in ("tls", "starttls"):
                    ctxs = make_tls_contexts(tmp_path)
                srv = FakeImapServer(
                    tls=ctxs[0] if kw.get("mode") == "tls" else None,
                    starttls_ctx=ctxs[0] if kw.get("mode") == "starttls" else None,
                    literal_plus=kw.get("literal_plus", False))
                await srv.start()
                try:
                    def client(**over):
                        args = dict(security={"tls": "tls", "starttls": "starttls"}
                                    .get(kw.get("mode"), "none"),
                                    ssl_context=ctxs[1] if ctxs else None,
                                    allow_insecure=True, timeout=5)
                        args.update(over)
                        return ImapClient("127.0.0.1", srv.port, **args)
                    await fn(srv, client)
                finally:
                    await srv.stop()
            run(main())
        test.__name__ = fn.__name__
        return test
    return deco


@with_server(mode="tls")
async def test_tls_login_list_select(srv, mk):
    srv.box("Entrata & Uscita")
    c = mk()
    await c.connect()
    assert c.encrypted and "IMAP4REV1" in c.capabilities
    await c.login("ada", "secret")
    names = {f.name for f in await c.list_folders()}
    assert {"INBOX", "Entrata & Uscita"} <= names
    srv.deliver("INBOX", M1)
    sel = await c.select("INBOX")
    assert (sel.exists, sel.uidvalidity, sel.uidnext) == (1, 1000, 2)
    assert "\\Seen" in sel.flags
    await c.logout()


@with_server(mode="tls")
async def test_bad_password(srv, mk):
    c = mk()
    await c.connect()
    with pytest.raises(ImapCommandError) as e:
        await c.login("ada", "wrong")
    assert e.value.code[0] == "AUTHENTICATIONFAILED"
    await c.close()


@with_server(mode="tls")
async def test_untrusted_certificate_rejected(srv, mk):
    import ssl
    c = mk(ssl_context=ssl.create_default_context())
    with pytest.raises(ssl.SSLError):
        await c.connect()


@with_server(mode="starttls")
async def test_starttls_then_login(srv, mk):
    c = mk()
    await c.connect()
    assert c.encrypted and "STARTTLS" not in c.capabilities
    await c.authenticate_plain("ada", "secret")
    await c.logout()


@with_server(mode="starttls")
async def test_plaintext_login_refused(srv, mk):
    c = mk(security="none")
    await c.connect()
    with pytest.raises(ImapError):          # server advertises LOGINDISABLED
        await c.login("ada", "secret")
    assert not any("LOGIN" in l for l in srv.log)
    await c.close()


def test_credentials_refused_without_opt_in():
    c = ImapClient("h", security="tls")
    c.allow_insecure = False
    with pytest.raises(InsecureConnection):
        asyncio.run(c.login("u", "p"))


def test_none_requires_explicit_opt_in():
    with pytest.raises(InsecureConnection):
        ImapClient("h", security="none")


@with_server()
async def test_fetch_search_store(srv, mk):
    srv.deliver("INBOX", M1)
    srv.deliver("INBOX", M2, flags=["\\Seen"])
    c = mk(allow_insecure=True)
    await c.connect()
    await c.login("ada", "secret")
    await c.select("INBOX")
    got = await c.uid_fetch("1:*", "UID FLAGS RFC822.SIZE BODY.PEEK[]")
    assert got[1]["BODY[]"] == M1 and got[2]["FLAGS"] == ["\\Seen"]
    assert int(got[1]["RFC822.SIZE"]) == len(M1)
    head = await c.uid_fetch("2", "BODY.PEEK[HEADER]")
    assert head[2]["BODY[HEADER]"].startswith(b"From: b@x.org")
    assert await c.uid_search("UNSEEN") == [1]
    assert await c.uid_search("SUBJECT two") == [2]
    await c.uid_store("1", "+FLAGS", ["\\Seen"])
    assert await c.uid_search("UNSEEN") == []
    await c.close()


@with_server(literal_plus=True)
async def test_append_copy_move_expunge(srv, mk):
    srv.box("Archive")
    c = mk()
    await c.connect()
    await c.login("ada", "secret")
    uidv, uid = await c.append("INBOX", M1, flags=["\\Seen"])
    assert uid == 1 and srv.boxes["INBOX"].msgs[0].raw == M1
    await c.select("INBOX")
    await c.uid_copy("1", "Archive")
    await c.uid_move("1", "Archive")
    assert len(srv.boxes["Archive"].msgs) == 2
    assert srv.boxes["INBOX"].msgs == []
    await c.close()


@with_server()
async def test_qresync_resync(srv, mk):
    for raw in (M1, M2, M1):
        srv.deliver("INBOX", raw)
    c = mk()
    await c.connect()
    await c.login("ada", "secret")
    await c.enable("CONDSTORE", "QRESYNC")
    first = await c.select("INBOX")
    saved = (first.uidvalidity, first.highestmodseq)
    await c.close_mailbox()
    # offline changes on the server: flag uid 1, expunge uid 2, new uid 4
    box = srv.boxes["INBOX"]
    box.msgs[0].flags.add("\\Seen")
    box.modseq += 1
    box.msgs[0].modseq = box.modseq
    gone = box.msgs.pop(1)
    box.modseq += 1
    box.expunged.append((gone.uid, box.modseq))
    srv.deliver("INBOX", M2)
    second = await c.select("INBOX", qresync=saved)
    assert second.vanished == [2]
    changed = {int(d["UID"]): d for d in second.changed}
    assert set(changed) == {1, 4}
    assert changed[1]["FLAGS"] == ["\\Seen"]
    assert second.highestmodseq > saved[1]
    await c.close()


@with_server()
async def test_changedsince_fetch(srv, mk):
    srv.deliver("INBOX", M1)
    c = mk()
    await c.connect()
    await c.login("ada", "secret")
    await c.enable("CONDSTORE")
    sel = await c.select("INBOX")
    srv.deliver("INBOX", M2)
    got = await c.uid_fetch("1:*", "FLAGS", changed_since=sel.highestmodseq)
    assert list(got) == [2]
    await c.close()


@with_server()
async def test_idle_delivers_event_and_times_out(srv, mk):
    c = mk()
    await c.connect()
    await c.login("ada", "secret")
    await c.select("INBOX")
    assert await c.idle_wait(timeout=0.2) == []
    asyncio.get_running_loop().call_later(0.1, srv.deliver, "INBOX", M1)
    events = await c.idle_wait(timeout=5)
    assert [(e.kind, e.number) for e in events] == [("EXISTS", 1)]
    await c.noop()   # connection still in sync after IDLE
    await c.close()


@with_server()
async def test_unknown_mailbox_error(srv, mk):
    c = mk()
    await c.connect()
    await c.login("ada", "secret")
    with pytest.raises(ImapCommandError):
        await c.select("Nope")
    await c.close()
