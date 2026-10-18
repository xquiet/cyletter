# SPDX-License-Identifier: GPL-3.0-or-later
"""Tiny SMTP submission server for tests (not conforming)."""

import asyncio
import base64


class FakeSmtpServer:
    def __init__(self, *, tls=None, starttls_ctx=None, users=None,
                 require_auth=True, reject_rcpt=(), data_reply=None,
                 oauth_tokens=None):
        self.oauth_tokens = oauth_tokens      # {access token: user}; None = no OAuth
        self.oauth_seen = []
        self.tls_ctx, self.starttls_ctx = tls, starttls_ctx
        self.users = users or {"ada": "secret"}
        self.require_auth = require_auth
        self.reject_rcpt = {r.lower() for r in reject_rcpt}
        self.data_reply = data_reply          # e.g. "452 mailbox full"
        self.messages = []                    # (mail_from, [rcpts], data bytes)
        self.log = []
        self.writers = []
        self.server = self.port = None

    async def start(self):
        self.server = await asyncio.start_server(
            self._session, "127.0.0.1", 0, ssl=self.tls_ctx)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        self.server.close()
        for w in self.writers:
            w.close()
        await self.server.wait_closed()

    async def _session(self, r, w):
        self.writers.append(w)
        try:
            await self._run(r, w)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            w.close()

    async def _run(self, r, w):
        tls = self.tls_ctx is not None
        authed, mail_from, rcpts = False, None, []

        def send(line):
            w.write(line.encode() + b"\r\n")

        send("220 fake ESMTP ready")
        await w.drain()
        while True:
            line = (await r.readline()).decode("latin-1").rstrip("\r\n")
            if not line:
                return
            self.log.append(line)
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "EHLO":
                send("250-fake")
                if not tls and self.starttls_ctx:
                    send("250-STARTTLS")
                if tls or not self.starttls_ctx:
                    send("250-AUTH PLAIN LOGIN" + (
                        " XOAUTH2 OAUTHBEARER" if self.oauth_tokens is not None else ""))
                send("250 8BITMIME")
            elif cmd == "STARTTLS":
                send("220 go ahead")
                await w.drain()
                await w.start_tls(self.starttls_ctx)
                tls = True
            elif cmd == "AUTH":
                mech, _, ir = arg.partition(" ")
                if mech.upper() == "PLAIN":
                    if not ir:
                        send("334 ")
                        await w.drain()
                        ir = (await r.readline()).decode().strip()
                    _, u, p = base64.b64decode(ir).decode().split("\x00")
                elif mech.upper() == "LOGIN":
                    send("334 " + base64.b64encode(b"Username:").decode())
                    await w.drain()
                    u = base64.b64decode((await r.readline()).strip()).decode()
                    send("334 " + base64.b64encode(b"Password:").decode())
                    await w.drain()
                    p = base64.b64decode((await r.readline()).strip()).decode()
                elif mech.upper() in ("XOAUTH2", "OAUTHBEARER") \
                        and self.oauth_tokens is not None:
                    if not ir:
                        send("334 ")
                        await w.drain()
                        ir = (await r.readline()).decode().strip()
                    raw = base64.b64decode(ir).decode()
                    self.oauth_seen.append((mech.upper(), raw))
                    fields = dict(x.split("=", 1) for x in raw.split("\x01") if "=" in x)
                    bearer = fields.get("auth", "")
                    token = bearer[7:] if bearer.startswith("Bearer ") else None
                    if mech.upper() == "XOAUTH2":
                        u = fields.get("user")
                    else:
                        u = raw.split(",")[1][2:]
                    if self.oauth_tokens.get(token) == u and u is not None:
                        authed = True
                        send("235 ok")
                    else:
                        send("334 " + base64.b64encode(b'{"status":"401"}').decode())
                        await w.drain()
                        await r.readline()
                        send("535 5.7.8 token rejected")
                    await w.drain()
                    continue
                else:
                    send("504 unsupported")
                    await w.drain()
                    continue
                authed = self.users.get(u) == p
                send("235 ok" if authed else "535 5.7.8 bad credentials")
            elif cmd == "MAIL":
                if self.require_auth and not authed:
                    send("530 5.7.0 authentication required")
                else:
                    mail_from = arg.split(":", 1)[1].strip().strip("<>").split()[0].strip("<>")
                    rcpts = []
                    send("250 ok")
            elif cmd == "RCPT":
                addr = arg.split(":", 1)[1].strip().strip("<>")
                if addr.lower() in self.reject_rcpt:
                    send("550 5.1.1 no such user")
                else:
                    rcpts.append(addr)
                    send("250 ok")
            elif cmd == "DATA":
                if not rcpts:
                    send("503 no valid recipients")
                else:
                    send("354 end with <CRLF>.<CRLF>")
                    await w.drain()
                    chunks = []
                    while True:
                        ln = await r.readline()
                        if ln == b".\r\n":
                            break
                        chunks.append(ln[1:] if ln.startswith(b"..") else ln)
                    if self.data_reply:
                        send(self.data_reply)
                    else:
                        self.messages.append((mail_from, rcpts, b"".join(chunks)))
                        send("250 queued")
            elif cmd == "RSET":
                mail_from, rcpts = None, []
                send("250 ok")
            elif cmd == "NOOP":
                send("250 ok")
            elif cmd == "QUIT":
                send("221 bye")
                await w.drain()
                return
            else:
                send("500 unknown")
            await w.drain()
