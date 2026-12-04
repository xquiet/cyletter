# SPDX-License-Identifier: GPL-3.0-or-later
"""Integration tests against a real Dovecot (skipped when it is not installed)."""

import asyncio
import ssl

import pytest

from cyletter.core.imap import ImapClient, ImapError, InsecureConnection
from cyletter.core.store import Archive, kdf
from cyletter.core.sync import actions, sync_account
from tests import dovecot_harness

pytestmark = pytest.mark.skipif(not dovecot_harness.available(),
                                reason="dovecot/openssl not installed")


@pytest.fixture(scope="module")
def dovecot():
    d = dovecot_harness.Dovecot().start()
    yield d
    d.stop()


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch):
    monkeypatch.setitem(kdf.KDF_PROFILES, 1, kdf.KdfParams(1, 8, 1))


def msg(n, subject=None, body=b"", extra=b""):
    return (b"From: s%d@x.org\r\nTo: me@x.org\r\nSubject: %s\r\nDate: Sat, 17 Oct 2026 "
            b"10:00:%02d +0000\r\nMessage-ID: <m%d@x.org>\r\n%s\r\nbody %d\r\n%s"
            % (n, (subject or "msg %d" % n).encode(), n % 60, n, extra, n, body))


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 60))


def client(d, **kw):
    ctx = ssl.create_default_context(cafile=str(d.cafile))
    args = dict(security="tls", ssl_context=ctx, timeout=15)
    port = d.imaps_port
    if kw.get("security") in ("starttls", "none"):
        port = d.imap_port
    args.update(kw)
    return ImapClient("127.0.0.1", port, **args)


async def login(d, **kw):
    c = client(d, **kw)
    await c.connect()
    await c.login(d.USER, d.PASSWORD)
    return c


def fresh_box(d, name):
    """Create an empty mailbox through an independent connection."""
    raw = d.raw()
    raw.create(name)
    raw.logout()


def server_flags(d, box):
    raw = d.raw()
    raw.select(box)
    _, data = raw.uid("FETCH", "1:*", "(FLAGS)")
    raw.logout()
    return data


def test_capabilities_and_login_rules(dovecot):
    async def main():
        c = client(dovecot)
        await c.connect()
        print("CAPS", sorted(c.capabilities))
        assert "IMAP4REV1" in c.capabilities
        with pytest.raises(Exception):
            await c.login(dovecot.USER, "wrong")
        await c.close()
        c = await login(dovecot)
        print("CAPS after login", sorted(c.capabilities))
        assert {"IDLE", "UIDPLUS"} <= c.capabilities
        await c.close()
        # untrusted certificate is refused
        with pytest.raises(ssl.SSLError):
            await client(dovecot, ssl_context=ssl.create_default_context()).connect()
        # plaintext listener: STARTTLS works, cleartext LOGIN is refused
        s = client(dovecot, security="starttls")
        await s.connect()
        assert s.encrypted
        await s.login(dovecot.USER, dovecot.PASSWORD)
        await s.close()
        # Dovecot treats loopback as a secure channel, so with the explicit
        # opt-in a cleartext login is accepted here; without it we refuse.
        p = client(dovecot, security="none", allow_insecure=True)
        await p.connect()
        assert not p.encrypted
        p.allow_insecure = False
        with pytest.raises(InsecureConnection):
            await p.login(dovecot.USER, dovecot.PASSWORD)
        await p.close()
        with pytest.raises(InsecureConnection):
            client(dovecot, security="none")
    run(main())


def test_initial_sync_roundtrip_and_special_folders(dovecot, tmp_path):
    fresh_box(dovecot, "Entrata & Uscita".replace("&", "&-"))    # UTF-7 on the wire
    raw = dovecot.raw()
    big = b"x" * 600 + b"\r\n"
    sent_bytes = []
    for n in range(1, 31):
        body = big * 2000 if n == 7 else b""             # one ~1.2 MB message
        m = msg(n, body=body)
        sent_bytes.append(m)
        raw.append("INBOX", "", None, m)
    raw.append("Entrata &- Uscita", "", None, msg(99, "in the ampersand box"))
    raw.logout()

    async def main():
        arch = Archive.create(tmp_path / "a.cyletter", "pw")
        acc = arch.add_account("dv", "imap")
        c = await login(dovecot)
        report = await sync_account(arch, acc, c, batch=7, window=None)
        assert report["INBOX"].added == 30
        fid = arch.folder_by_remote(acc, "INBOX")
        stored = {r[0]: arch.raw_message(r[0]) for r in arch.list_messages(fid)}
        assert sorted(stored.values()) == sorted(sent_bytes)    # byte-exact
        names = {p: su for _i, p, su, _n in arch.folder_paths(acc)}
        assert names["Sent"] == "sent" and names["Trash"] == "trash"
        assert names["INBOX"] == "inbox" and "Entrata & Uscita" in names
        assert report["Entrata & Uscita"].added == 1
        await c.close()
        arch.close()
    run(main())


def test_incremental_sync_flags_expunge_new(dovecot, tmp_path):
    fresh_box(dovecot, "Inc")
    raw = dovecot.raw()
    for n in range(1, 6):
        raw.append("Inc", "", None, msg(n))
    raw.logout()

    async def main():
        arch = Archive.create(tmp_path / "a.cyletter", "pw")
        acc = arch.add_account("dv", "imap")
        c = await login(dovecot)
        print("QRESYNC advertised:", "QRESYNC" in c.capabilities,
              "CONDSTORE:", "CONDSTORE" in c.capabilities)
        await sync_account(arch, acc, c, only={"Inc"})
        fid = arch.folder_by_remote(acc, "Inc")
        await c.close()

        other = dovecot.raw()                              # out-of-band changes
        other.select("Inc")
        other.uid("STORE", "2", "+FLAGS", "(\\Seen \\Flagged)")
        other.uid("STORE", "3", "+FLAGS", "(\\Deleted)")
        other.expunge()
        other.append("Inc", "", None, msg(6))
        other.logout()

        c = await login(dovecot)
        selects = []
        real_select = c.select

        async def spy(*a, **kw):
            selects.append(kw.get("qresync"))
            return await real_select(*a, **kw)
        c.select = spy
        r = (await sync_account(arch, acc, c, only={"Inc"}))["Inc"]
        assert selects and selects[0] is not None, "QRESYNC path was not used"
        assert (r.added, r.removed) == (1, 1) and r.flags_changed >= 1
        subs = [x[3] for x in arch.list_messages(fid)]
        assert subs == ["msg 1", "msg 2", "msg 4", "msg 5", "msg 6"]
        flags = {x[1]: x[5] for x in arch.list_messages(fid)}
        assert flags[2] == "\\Flagged \\Seen"
        again = (await sync_account(arch, acc, c, only={"Inc"}))["Inc"]
        assert (again.added, again.removed, again.flags_changed) == (0, 0, 0)
        await c.close()
        arch.close()
    run(main())


def test_push_flags_move_delete(dovecot, tmp_path):
    fresh_box(dovecot, "Push")
    raw = dovecot.raw()
    for n in range(1, 4):
        raw.append("Push", "", None, msg(n))
    raw.logout()

    async def main():
        arch = Archive.create(tmp_path / "a.cyletter", "pw")
        acc = arch.add_account("dv", "imap")
        c = await login(dovecot)
        await sync_account(arch, acc, c)
        fid = arch.folder_by_remote(acc, "Push")
        mids = [r[0] for r in arch.list_messages(fid)]
        actions.mark_read(arch, mids[0])
        actions.mark_flagged(arch, mids[1])
        actions.delete_message(arch, mids[2])                  # -> Trash
        rep = await sync_account(arch, acc, c)
        assert rep.push.done == 3 and rep.push.dropped == []
        raw = dovecot.raw()
        raw.select("Push")
        _, data = raw.uid("FETCH", "1:*", "(FLAGS)")
        text = b" ".join(d if isinstance(d, bytes) else d[0] for d in data)
        assert b"\\Seen" in text and b"\\Flagged" in text and text.count(b"UID") == 2
        raw.select("Trash")
        _, t = raw.uid("SEARCH", None, "ALL")
        assert t[0].split() == [b"1"]
        raw.logout()
        await c.close()
        arch.close()
    run(main())


def test_idle_wakes_on_new_mail(dovecot):
    async def main():
        fresh_box(dovecot, "Idle")
        c = await login(dovecot)
        await c.select("Idle")
        assert await c.idle_wait(timeout=1) == []
        loop = asyncio.get_running_loop()

        def deliver():
            r = dovecot.raw()
            r.append("Idle", "", None, msg(1))
            r.logout()
        loop.call_later(0.5, deliver)
        events = await c.idle_wait(timeout=20)
        assert any(e.kind == "EXISTS" for e in events), events
        await c.noop()
        await c.close()
    run(main())


def test_append_with_literal_and_uidplus(dovecot):
    async def main():
        c = await login(dovecot)
        uidv, uid = await c.append("Sent", msg(1, "filed"), flags=["\\Seen"])
        assert uid >= 1
        sel = await c.select("Sent")
        got = await c.uid_fetch(str(uid), "FLAGS BODY.PEEK[]")
        assert got[uid]["BODY[]"] == msg(1, "filed")
        assert "\\Seen" in got[uid]["FLAGS"] and sel.uidvalidity == uidv
        await c.close()
    run(main())
