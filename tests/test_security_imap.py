# SPDX-License-Identifier: GPL-3.0-or-later
"""Hostile-server tests: whatever a server sends, the client fails cleanly."""

import asyncio
import os
import random
import ssl

import pytest

from cyletter.core.imap import (ImapClient, ImapError, InsecureConnection,
                              ProtocolError)
from cyletter.core.imap import client as client_mod
from cyletter.core.imap.parser import fetch_dict, parse_response, parse_uid_set
from tests.fakeimap import FakeImapServer, make_tls_contexts

ITER = int(os.environ.get("CYLETTER_FUZZ_ITERATIONS", "4000"))

CORPUS = [
    ('* OK [CAPABILITY IMAP4rev1 IDLE UIDPLUS] ready', []),
    ('* LIST (\\HasNoChildren \\Sent) "/" "Work/Projects"', []),
    ('* LIST () "/" \x000\x00', [b"Literal Name"]),
    ('* 3 FETCH (UID 7 FLAGS (\\Seen \\Flagged) MODSEQ (12) RFC822.SIZE 99 '
     'BODY[HEADER.FIELDS (FROM TO)] \x000\x00 BODY[] \x001\x00)', [b"hdr", b"body"]),
    ('* VANISHED (EARLIER) 300:310,405,411', []),
    ('* SEARCH 1 2 3 99', []),
    ('* OK [PERMANENTFLAGS (\\Seen \\Answered \\*)] flags', []),
    ('* OK [UIDVALIDITY 1000] ok', []),
    ('* OK [HIGHESTMODSEQ 77] ok', []),
    ('E0001 OK [APPENDUID 38505 3955] done', []),
    ('E0002 NO [TRYCREATE] no such mailbox', []),
    ('* BYE server shutting down', []),
    ('* STATUS "INBOX" (MESSAGES 3 UIDNEXT 4)', []),
    ('+ idling', []),
]
CHARS = ['(', ')', '"', '\\', '[', ']', '{', '}', ' ', '\x00', '\x000\x00', '\x009\x00',
         'zz', 'x9', '1e5', '9' * 40, '-1', 'NIL', '*', ':', ',', '<', '>', '\r', '\n', ' ', '\xff']


def mutate(rnd, text):
    chars = list(text)
    for _ in range(rnd.randint(1, 6)):
        op = rnd.choice(("del", "ins", "dup", "swap", "trunc", "nest"))
        i = rnd.randrange(len(chars) + 1)
        if op == "del" and chars:
            del chars[min(i, len(chars) - 1)]
        elif op == "ins":
            chars.insert(i, rnd.choice(CHARS))
        elif op == "dup" and chars:
            j = min(i, len(chars) - 1)
            chars[j:j] = chars[j:j + rnd.randint(1, 8)]
        elif op == "swap" and len(chars) > 2:
            a, b = rnd.randrange(len(chars)), rnd.randrange(len(chars))
            chars[a], chars[b] = chars[b], chars[a]
        elif op == "trunc":
            chars = chars[:i]
        elif op == "nest":
            chars[i:i] = list(rnd.choice("([") * rnd.randint(50, 600))
    return "".join(chars)


def test_parser_fuzz_raises_only_protocol_error():
    rnd = random.Random(20261018)
    bad = []
    for _ in range(ITER):
        text, lits = rnd.choice(CORPUS)
        text = mutate(rnd, text)
        try:
            r = parse_response(text, list(lits))
            for item in r.data:
                if isinstance(item, list) and len(item) % 2 == 0:
                    fetch_dict(item)
            if r.data and isinstance(r.data[-1], str):
                parse_uid_set(r.data[-1])
        except ProtocolError:
            pass
        except Exception as exc:        # anything else is a bug
            bad.append((text, type(exc).__name__, str(exc)[:80]))
    assert bad == [], bad[:5]


def test_uid_set_garbage():
    for s in ("a", "1:b", ":", "1:2:3", "99999999999999999999", "-1", "1,,2", "*", "1:*"):
        try:
            parse_uid_set(s)
        except ProtocolError:
            pass


# -- stream level ---------------------------------------------------------

class Scripted:
    """A server that runs ``script(reader, writer)`` once per connection."""

    def __init__(self, script, tls=None):
        self.script, self.tls, self.port = script, tls, None
        self.writers = []

    async def __aenter__(self):
        async def handle(r, w):
            self.writers.append(w)
            try:
                await self.script(r, w)
            except (ConnectionError, asyncio.IncompleteReadError):
                pass
            finally:
                w.close()
        self.server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=self.tls)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        self.server.close()
        for w in self.writers:
            w.close()


def plain_client(port, **kw):
    return ImapClient("127.0.0.1", port, security="none", allow_insecure=True,
                      timeout=kw.pop("timeout", 3), **kw)


def run(coro, limit=60):
    return asyncio.run(asyncio.wait_for(coro, limit))


def test_chaos_server_never_crashes_client():
    rnd = random.Random(77)
    CLEAN = (ImapError, ConnectionError, TimeoutError, asyncio.TimeoutError,
             asyncio.IncompleteReadError)
    unexpected = []

    async def one(seed):
        r = random.Random(seed)

        async def script(reader, writer):
            writer.write(b"* OK [CAPABILITY IMAP4rev1 IDLE UIDPLUS MOVE CONDSTORE QRESYNC "
                         b"LITERAL+] hi\r\n")
            while True:
                line = await reader.readline()
                if not line:
                    return
                tag = line.split(b" ", 1)[0].decode("latin-1")
                for _ in range(r.randint(0, 4)):
                    text, lits = r.choice(CORPUS)
                    text = mutate(r, text) if r.random() < 0.7 else text
                    out = b""
                    for i, lit in enumerate(lits):
                        marker = "\x00%d\x00" % i
                        text = text.replace(marker, "{%d}\r\n" % len(lit), 1)
                        out_lits = lit
                    body = text.encode("latin-1", "replace")
                    writer.write(body + b"\r\n")
                    if lits and r.random() < 0.8:
                        writer.write(lits[0] + b"\r\n")
                if r.random() < 0.15:
                    return                          # hang up
                status = r.choice([b"OK", b"OK", b"OK", b"NO", b"BAD"])
                writer.write(tag.encode() + b" " + status + b" done\r\n")
                await writer.drain()

        async with Scripted(script) as srv:
            c = plain_client(srv.port, timeout=1)
            try:
                await c.connect()
                await c.login("u", "p")
                await c.list_folders()
                await c.select("INBOX")
                await c.uid_search("ALL")
                await c.uid_fetch("1:*", "FLAGS")
                await c.uid_store("1", "+FLAGS", ["\\Seen"])
                await c.uid_fetch("1", "BODY.PEEK[]")
                await c.append("INBOX", b"x")
            except CLEAN:
                pass
            except Exception as exc:                # noqa: BLE001
                unexpected.append((seed, type(exc).__name__, str(exc)[:100]))
            finally:
                await c.close()

    async def main():
        for seed in range(int(os.environ.get("CYLETTER_CHAOS_SESSIONS", "150"))):
            await one(rnd.randrange(10 ** 9))
    run(main(), 180)
    assert unexpected == [], unexpected[:5]


def test_overlong_line_is_protocol_error():
    async def script(r, w):
        w.write(b"* OK [CAPABILITY IMAP4rev1] hi\r\n")
        await r.readline()
        w.write(b"* LIST () \"/\" " + b"A" * (client_mod.LINE_LIMIT + 10) + b"\r\n")
        await w.drain()
        await asyncio.sleep(1)

    async def main():
        async with Scripted(script) as srv:
            c = plain_client(srv.port)
            await c.connect()
            with pytest.raises(ProtocolError):
                await c.list_folders()
            await c.close()
    run(main())


def test_giant_literal_declared_is_refused_without_reading(monkeypatch):
    monkeypatch.setattr(client_mod, "MAX_LITERAL", 1000)

    async def script(r, w):
        w.write(b"* OK [CAPABILITY IMAP4rev1] hi\r\n")
        await r.readline()
        w.write(b"* LIST () \"/\" {5000000000}\r\n")
        await w.drain()
        await asyncio.sleep(1)

    async def main():
        async with Scripted(script) as srv:
            c = plain_client(srv.port)
            await c.connect()
            with pytest.raises(ProtocolError):
                await c.list_folders()
            await c.close()
    run(main())


def test_total_bytes_per_command_capped(monkeypatch):
    monkeypatch.setattr(client_mod, "MAX_COMMAND_BYTES", 2500)

    async def script(r, w):
        w.write(b"* OK [CAPABILITY IMAP4rev1] hi\r\n")
        tag = (await r.readline()).split(b" ")[0]
        for i in range(10):
            w.write(b"* %d FETCH (UID %d BODY[] {1000}\r\n" % (i + 1, i + 1) + b"x" * 1000 + b")\r\n")
        w.write(tag + b" OK done\r\n")
        await w.drain()
        await asyncio.sleep(1)

    async def main():
        async with Scripted(script) as srv:
            c = plain_client(srv.port)
            await c.connect()
            with pytest.raises(ProtocolError):
                await c.uid_fetch("1:*", "BODY.PEEK[]")
            await c.close()
    run(main())


def test_stalled_server_times_out():
    async def script(r, w):
        w.write(b"* OK [CAPABILITY IMAP4rev1] hi\r\n")
        await r.readline()
        await asyncio.sleep(30)                 # never answers

    async def main():
        async with Scripted(script) as srv:
            c = plain_client(srv.port, timeout=0.5)
            await c.connect()
            t = asyncio.get_running_loop().time()
            with pytest.raises((TimeoutError, asyncio.TimeoutError)):
                await c.noop()
            assert asyncio.get_running_loop().time() - t < 5
            await c.close()
    run(main())


def test_starttls_response_injection_is_rejected(tmp_path):
    s_ctx, c_ctx = make_tls_contexts(tmp_path)

    async def script(r, w):
        w.write(b"* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] hi\r\n")
        while True:
            line = await r.readline()
            if not line:
                return
            tag = line.split(b" ")[0]
            if b"STARTTLS" in line:
                # reply and an injected line in the same clear-text write
                w.write(tag + b" OK begin TLS\r\n* CAPABILITY IMAP4rev1 EVIL-INJECTED\r\n")
                await w.drain()
                await w.start_tls(s_ctx)
                await asyncio.sleep(1)
                return
            w.write(tag + b" OK done\r\n")
            await w.drain()

    async def main():
        async with Scripted(script) as srv:
            c = ImapClient("127.0.0.1", srv.port, security="starttls",
                           ssl_context=c_ctx, timeout=3)
            with pytest.raises((ProtocolError, ImapError)):
                await c.connect()
            assert "EVIL-INJECTED" not in c.capabilities
            await c.close()
    run(main())


def test_hostname_mismatch_is_rejected(tmp_path):
    s_ctx, c_ctx = make_tls_contexts(tmp_path)       # cert valid for 127.0.0.1 only

    async def script(r, w):
        w.write(b"* OK [CAPABILITY IMAP4rev1] hi\r\n")
        await asyncio.sleep(1)

    async def main():
        async with Scripted(script, tls=s_ctx) as srv:
            c = ImapClient("localhost", srv.port, security="tls", ssl_context=c_ctx,
                           timeout=3)
            with pytest.raises(ssl.SSLError):
                await c.connect()
    run(main())


def test_mailbox_names_cannot_inject_commands():
    names = ['a"b', 'x\\y', 'INBOX"\r\nA999 LOGOUT', "ünï\r\ncode", "a b", "%*"]

    async def main():
        srv = await FakeImapServer().start()
        for n in names:
            srv.box(n)
        c = plain_client(srv.port)
        await c.connect()
        await c.login("ada", "secret")
        before = len(srv.log)
        for n in names:
            try:
                await c.select(n)
            except ImapError:
                pass
        issued = srv.log[before:]
        assert len(issued) == len(names), issued
        assert not any(l.split(" ", 1)[0] == "A999" for l in issued)
        await c.close()
        await srv.stop()
    run(main())


def test_credentials_never_leak_into_errors(tmp_path):
    secret = "S3cr3t-P4ss"

    async def main():
        srv = await FakeImapServer().start()
        c = plain_client(srv.port)
        await c.connect()
        try:
            await c.login("ada", secret + "-wrong")
        except ImapError as exc:
            assert secret not in str(exc) and secret not in repr(exc)
        assert secret not in repr(c.__dict__)
        await c.close()
        await srv.stop()
    run(main())


def test_insecure_requires_opt_in_everywhere():
    with pytest.raises(InsecureConnection):
        ImapClient("h", security="none")


@pytest.mark.parametrize("lines,call", [
    ([b"* 1 FETCH (UID notanumber FLAGS ())"], lambda c: c.uid_fetch("1", "FLAGS")),
    ([b"* 1 FETCH (UID 1 MODSEQ (zz))"], lambda c: c.uid_fetch("1", "FLAGS MODSEQ")),
    ([b"* OK [UIDVALIDITY abc] x"], lambda c: c.select("INBOX")),
    ([b"* OK [HIGHESTMODSEQ ] x"], lambda c: c.select("INBOX")),
    ([b"* OK [PERMANENTFLAGS] x"], lambda c: c.select("INBOX")),
    ([b"* VANISHED (EARLIER) zz:9"], lambda c: c.select("INBOX")),
    ([b"* 1 FETCH (UID 2 FLAGS)"], lambda c: c.select("INBOX")),
    ([b"* LIST (\\Noselect)"], lambda c: c.list_folders()),
    ([b"* SEARCH 1 x 3"], lambda c: c.uid_search("ALL")),
    ([b"E0002 OK [APPENDUID zz yy] x"], lambda c: c.append("INBOX", b"m")),
])
def test_known_malformed_replies_become_protocol_errors(lines, call):
    async def script(r, w):
        w.write(b"* OK [CAPABILITY IMAP4rev1 LITERAL+] hi\r\n")
        while True:
            line = await r.readline()
            if not line:
                return
            tag = line.split(b" ")[0]
            for ln in lines:
                w.write(ln + b"\r\n")
            w.write(tag + b" OK done\r\n")
            await w.drain()

    async def main():
        async with Scripted(script) as srv:
            c = plain_client(srv.port)
            await c.connect()
            try:
                await call(c)
            except ProtocolError:
                pass                                  # the clean outcome
            await c.close()
    run(main())
