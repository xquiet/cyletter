# SPDX-License-Identifier: GPL-3.0-or-later
"""Small in-memory IMAP server for tests (not a conforming implementation).

Supports: CAPABILITY STARTTLS LOGIN AUTHENTICATE(PLAIN) LIST SELECT EXAMINE
ENABLE UID FETCH/SEARCH/STORE/COPY/MOVE APPEND EXPUNGE CLOSE NOOP IDLE LOGOUT,
CONDSTORE (MODSEQ, CHANGEDSINCE, UNCHANGEDSINCE) and QRESYNC (SELECT resync).
"""

import asyncio
import base64
import re
import ssl


class Msg:
    def __init__(self, uid, raw, flags, modseq):
        self.uid, self.raw, self.flags, self.modseq = uid, raw, set(flags), modseq
        self.date = "17-Oct-2026 10:00:00 +0000"


class Box:
    def __init__(self, name):
        self.name = name
        self.uidvalidity = 1000
        self.uidnext = 1
        self.modseq = 1
        self.msgs: list[Msg] = []
        self.expunged: list[tuple[int, int]] = []   # (uid, modseq)

    def add(self, raw, flags=()):
        self.modseq += 1
        m = Msg(self.uidnext, raw, flags, self.modseq)
        self.uidnext += 1
        self.msgs.append(m)
        return m


def split_args(s):
    """Split an argument string into tokens; parens grouped, quotes unescaped."""
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == " ":
            i += 1
        elif c == '"':
            j, buf = i + 1, []
            while s[j] != '"':
                if s[j] == "\\":
                    j += 1
                buf.append(s[j])
                j += 1
            out.append("".join(buf))
            i = j + 1
        elif c == "(":
            depth, j = 0, i
            while True:
                depth += (s[j] == "(") - (s[j] == ")")
                j += 1
                if depth == 0:
                    break
            out.append(("L", s[i + 1:j - 1]))
            i = j
        else:
            j = i
            while j < len(s) and s[j] != " ":
                j += 1
            out.append(s[i:j])
            i = j
    return out


def uidset(text, msgs):
    top = max((m.uid for m in msgs), default=0)
    wanted = set()
    for part in text.split(","):
        lo, _, hi = part.partition(":")
        a = top if lo == "*" else int(lo)
        b = a if not hi else (top if hi == "*" else int(hi))
        a, b = min(a, b), max(a, b)
        wanted.update(range(a, b + 1))
    return wanted


def compress(uids):
    uids = sorted(uids)
    parts, i = [], 0
    while i < len(uids):
        j = i
        while j + 1 < len(uids) and uids[j + 1] == uids[j] + 1:
            j += 1
        parts.append(str(uids[i]) if i == j else "%d:%d" % (uids[i], uids[j]))
        i = j + 1
    return ",".join(parts)


class FakeImapServer:
    def __init__(self, *, tls=None, starttls_ctx=None, users=None,
                 literal_plus=False, hide=(), oauth_tokens=None):
        self.oauth_tokens = oauth_tokens  # {access token: user}; None = no OAuth
        self.oauth_seen = []              # (mechanism, raw SASL string)
        self.tls_ctx = tls               # implicit TLS context (server side)
        self.starttls_ctx = starttls_ctx  # offer STARTTLS with this context
        self.users = users or {"ada": "secret"}
        self.literal_plus = literal_plus
        self.hide = {h.upper() for h in hide}
        self.boxes: dict[str, Box] = {"INBOX": Box("INBOX")}
        self.idlers: list[asyncio.Queue] = []
        self.server = None
        self.port = None
        self.log: list[str] = []         # command lines received
        self.writers: list = []
        self.attrs: dict[str, str] = {}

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

    def box(self, name):
        return self.boxes.setdefault(name, Box(name))

    def deliver(self, name, raw, flags=()):
        b = self.box(name)
        m = b.add(raw, flags)
        for q in self.idlers:
            q.put_nowait("* %d EXISTS" % len(b.msgs))
        return m

    # -- session -----------------------------------------------------------

    async def _session(self, reader, writer):
        self.writers.append(writer)
        s = _Session(self, reader, writer)
        try:
            await s.run()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()


class _Session:
    def __init__(self, srv, reader, writer):
        self.srv, self.r, self.w = srv, reader, writer
        self.tls = srv.tls_ctx is not None
        self.user = None
        self.sel: Box | None = None
        self.ro = False
        self.enabled: set[str] = set()

    def send(self, line):
        self.w.write(line.encode("latin-1") + b"\r\n")

    def caps(self):
        c = ["IMAP4rev1", "UIDPLUS", "MOVE", "IDLE", "ENABLE", "CONDSTORE",
             "QRESYNC", "SASL-IR"]
        if self.srv.literal_plus:
            c.append("LITERAL+")
        if not self.tls and self.srv.starttls_ctx:
            c += ["STARTTLS", "LOGINDISABLED"]
        else:
            c += ["AUTH=PLAIN"]
            if self.srv.oauth_tokens is not None:
                c += ["AUTH=XOAUTH2", "AUTH=OAUTHBEARER"]
        return " ".join(x for x in c if x not in self.srv.hide)

    async def read_command(self):
        line = (await self.r.readline())
        if not line:
            raise ConnectionError
        text = line[:-2].decode("latin-1")
        literals = []
        while True:
            m = re.search(r"\{(\d+)(\+?)\}$", text)
            if not m:
                break
            n = int(m.group(1))
            if not m.group(2):
                self.send("+ go ahead")
                await self.w.drain()
            data = await self.r.readexactly(n)
            literals.append(data)
            rest = (await self.r.readline())[:-2].decode("latin-1")
            text = text[:m.start()] + "\x00%d\x00" % (len(literals) - 1) + rest
        return text, literals

    async def run(self):
        self.send("* OK [CAPABILITY %s] fake ready" % self.caps())
        await self.w.drain()
        while True:
            text, lits = await self.read_command()
            self.srv.log.append(text)
            tag, _, rest = text.partition(" ")
            cmd, _, args = rest.partition(" ")
            cmd = cmd.upper()
            try:
                done = await self.dispatch(tag, cmd, args, lits)
            except Exception as exc:  # noqa: BLE001 - test server
                self.send("%s BAD %s" % (tag, exc))
                done = False
            await self.w.drain()
            if done:
                return

    def tokens(self, args, lits):
        toks = split_args(args)
        out = []
        for t in toks:
            if isinstance(t, str) and t.startswith("\x00"):
                out.append(lits[int(t.strip("\x00"))])
            else:
                out.append(t)
        return out

    async def dispatch(self, tag, cmd, args, lits):
        ok = lambda msg="done", code="": self.send(
            "%s OK %s%s" % (tag, ("[%s] " % code) if code else "", msg))
        if cmd == "CAPABILITY":
            self.send("* CAPABILITY " + self.caps())
            ok("CAPABILITY completed")
        elif cmd == "NOOP":
            ok()
        elif cmd == "LOGOUT":
            self.send("* BYE bye")
            ok("logged out")
            return True
        elif cmd == "STARTTLS":
            ok("begin TLS")
            await self.w.drain()
            await self.w.start_tls(self.srv.starttls_ctx)
            self.tls = True
        elif cmd == "LOGIN":
            if not self.tls and self.srv.starttls_ctx:
                return self.send("%s NO [PRIVACYREQUIRED] login disabled" % tag)
            u, p = [t.decode() if isinstance(t, bytes) else t
                    for t in self.tokens(args, lits)]
            self._auth(tag, u, p)
        elif cmd == "AUTHENTICATE":
            toks = self.tokens(args, lits)
            if toks[0].upper() in ("XOAUTH2", "OAUTHBEARER") \
                    and self.srv.oauth_tokens is not None:
                return await self._oauth(tag, toks)
            if toks[0].upper() != "PLAIN":
                return self.send("%s NO unsupported mechanism" % tag)
            if len(toks) > 1:
                ir = toks[1]
            else:
                self.send("+ ")
                await self.w.drain()
                ir = (await self.r.readline())[:-2].decode()
            _, u, p = base64.b64decode(ir).decode().split("\x00")
            self._auth(tag, u, p)
        elif not self.user:
            self.send("%s NO authenticate first" % tag)
        elif cmd == "ENABLE":
            for c in args.upper().split():
                if c in ("CONDSTORE", "QRESYNC") and c not in self.srv.hide:
                    self.enabled.add(c)
            self.send("* ENABLED " + " ".join(sorted(self.enabled)))
            ok()
        elif cmd == "LIST":
            for name in self.srv.boxes:
                attrs = self.srv.attrs.get(name, "\\HasNoChildren")
                self.send('* LIST (%s) "/" "%s"' % (attrs, name))
            ok("LIST completed")
        elif cmd in ("SELECT", "EXAMINE"):
            await self.select(tag, cmd, args, lits)
        elif cmd == "CLOSE":
            self.sel = None
            ok("closed")
        elif cmd == "EXPUNGE":
            self.expunge()
            ok("EXPUNGE completed")
        elif cmd == "APPEND":
            self.append(tag, args, lits)
        elif cmd == "UID":
            sub, _, subargs = args.partition(" ")
            await self.uid_cmd(tag, sub.upper(), subargs, lits)
        elif cmd == "IDLE":
            await self.idle(tag)
        else:
            self.send("%s BAD unknown command" % tag)

    async def _oauth(self, tag, toks):
        if len(toks) > 1:
            ir = toks[1]
        else:
            self.send("+ ")
            await self.w.drain()
            ir = (await self.r.readline())[:-2].decode()
        raw = base64.b64decode(ir).decode()
        self.srv.oauth_seen.append((toks[0].upper(), raw))
        fields = dict(p.split("=", 1) for p in raw.split("\x01") if "=" in p)
        if toks[0].upper() == "XOAUTH2":
            user, bearer = fields.get("user"), fields.get("auth", "")
        else:
            user = raw.split(",")[1][2:].replace("=2C", ",").replace("=3D", "=")
            bearer = fields.get("auth", "")
        token = bearer[7:] if bearer.startswith("Bearer ") else None
        if self.srv.oauth_tokens.get(token) == user and user is not None:
            self.user = user
            return self.send("%s OK [CAPABILITY %s] logged in" % (tag, self.caps()))
        err = base64.b64encode(b'{"status":"401","schemes":"Bearer"}').decode()
        self.send("+ " + err)
        await self.w.drain()
        await self.r.readline()                  # the client's acknowledgement
        self.send("%s NO [AUTHENTICATIONFAILED] invalid token" % tag)

    def _auth(self, tag, u, p):
        if self.srv.users.get(u) == p:
            self.user = u
            self.send("%s OK [CAPABILITY %s] logged in" % (tag, self.caps()))
        else:
            self.send("%s NO [AUTHENTICATIONFAILED] bad credentials" % tag)

    # -- mailbox commands --------------------------------------------------

    async def select(self, tag, cmd, args, lits):
        toks = self.tokens(args, lits)
        name = toks[0].decode() if isinstance(toks[0], bytes) else toks[0]
        if name not in self.srv.boxes:
            return self.send("%s NO [NONEXISTENT] no such mailbox" % tag)
        b = self.sel = self.srv.boxes[name]
        self.ro = cmd == "EXAMINE"
        resync = None
        if len(toks) > 1 and isinstance(toks[1], tuple):
            opts = toks[1][1].split(None, 1)
            if opts[0].upper() == "CONDSTORE":
                if "CONDSTORE" not in self.srv.hide:
                    self.enabled.add("CONDSTORE")
            elif opts[0].upper() == "QRESYNC":
                nums = re.findall(r"\d+", opts[1])
                resync = (int(nums[0]), int(nums[1]))
        self.send("* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)")
        self.send("* %d EXISTS" % len(b.msgs))
        self.send("* 0 RECENT")
        self.send("* OK [UIDVALIDITY %d] ok" % b.uidvalidity)
        self.send("* OK [UIDNEXT %d] ok" % b.uidnext)
        self.send("* OK [PERMANENTFLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft \\*)] ok")
        if self.enabled:
            self.send("* OK [HIGHESTMODSEQ %d] ok" % b.modseq)
        if resync and resync[0] == b.uidvalidity and "QRESYNC" in self.enabled:
            gone = [u for u, ms in b.expunged if ms > resync[1]]
            if gone:
                self.send("* VANISHED (EARLIER) %s" % compress(gone))
            for i, m in enumerate(b.msgs, 1):
                if m.modseq > resync[1]:
                    self.send("* %d FETCH (UID %d FLAGS (%s) MODSEQ (%d))"
                              % (i, m.uid, " ".join(sorted(m.flags)), m.modseq))
        self.send("%s OK [%s] %s completed"
                  % (tag, "READ-ONLY" if self.ro else "READ-WRITE", cmd))

    def expunge(self):
        b = self.sel
        seq = 0
        for m in list(b.msgs):
            seq += 1
            if "\\Deleted" in m.flags:
                b.msgs.remove(m)
                b.modseq += 1
                b.expunged.append((m.uid, b.modseq))
                if "QRESYNC" not in self.enabled:
                    self.send("* %d EXPUNGE" % seq)
                    seq -= 1
                else:
                    self.send("* VANISHED %d" % m.uid)
                    seq -= 1

    def append(self, tag, args, lits):
        toks = self.tokens(args, lits)
        name = toks[0].decode() if isinstance(toks[0], bytes) else toks[0]
        flags = []
        for t in toks[1:-1]:
            if isinstance(t, tuple):
                flags = t[1].split()
        raw = toks[-1]
        if name not in self.srv.boxes:
            return self.send("%s NO [TRYCREATE] no such mailbox" % tag)
        b = self.srv.boxes[name]
        m = b.add(raw, flags)
        self.send("%s OK [APPENDUID %d %d] APPEND completed"
                  % (tag, b.uidvalidity, m.uid))

    def fetch_line(self, seq, m, items, want_body):
        parts = ["UID %d" % m.uid]
        lits = []
        for it in items:
            u = it.upper()
            if u == "FLAGS":
                parts.append("FLAGS (%s)" % " ".join(sorted(m.flags)))
            elif u == "RFC822.SIZE":
                parts.append("RFC822.SIZE %d" % len(m.raw))
            elif u == "INTERNALDATE":
                parts.append('INTERNALDATE "%s"' % m.date)
            elif u == "MODSEQ":
                parts.append("MODSEQ (%d)" % m.modseq)
            elif u in ("BODY.PEEK[]", "BODY[]", "RFC822"):
                lits.append((u.replace(".PEEK", ""), m.raw))
            elif u in ("BODY.PEEK[HEADER]", "BODY[HEADER]"):
                head = m.raw.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
                lits.append((u.replace(".PEEK", ""), head))
        head = "* %d FETCH (%s" % (seq, " ".join(parts))
        for name, data in lits:
            head += " %s {%d}\r\n" % (name, len(data))
            self.w.write(head.encode("latin-1") + data)
            head = ""
        self.w.write((head + ")\r\n").encode("latin-1"))

    async def uid_cmd(self, tag, sub, args, lits):
        b = self.sel
        if b is None:
            return self.send("%s NO no mailbox selected" % tag)
        toks = self.tokens(args, lits)
        if sub == "FETCH":
            wanted = uidset(toks[0], b.msgs)
            items = toks[1][1].replace("(", " ").replace(")", " ")
            items = re.findall(r"[A-Za-z0-9.\[\]]+", items)
            since = None
            if len(toks) > 2 and isinstance(toks[2], tuple):
                mods = toks[2][1].split()
                since = int(mods[1])
                items = items + ["MODSEQ"]
                if "VANISHED" in [x.upper() for x in mods]:
                    gone = [u for u, ms in b.expunged if ms > since]
                    if gone:
                        self.send("* VANISHED (EARLIER) %s" % compress(gone))
            for i, m in enumerate(b.msgs, 1):
                if m.uid in wanted and (since is None or m.modseq > since):
                    self.fetch_line(i, m, items, True)
            self.send("%s OK UID FETCH completed" % tag)
        elif sub == "SEARCH":
            crit = args.upper()
            uids = []
            in_uids = in_seqs = None
            key = re.match(r"(UID )?([0-9*][0-9:*,]*)\s*$", crit)
            if key and key.group(1):            # UID SEARCH UID lo:hi
                in_uids = uidset(key.group(2), b.msgs)
            elif key:                           # UID SEARCH <sequence set>
                fake = [Msg(i, b"", (), 0) for i in range(1, len(b.msgs) + 1)]
                in_seqs = uidset(key.group(2), fake)
            for seq, m in enumerate(b.msgs, 1):
                if in_uids is not None and m.uid not in in_uids:
                    continue
                if in_seqs is not None and seq not in in_seqs:
                    continue
                if "UNSEEN" in crit and "\\Seen" in m.flags:
                    continue
                if "SUBJECT" in crit:
                    word = toks[toks.index(next(t for t in toks if str(t).upper() == "SUBJECT")) + 1]
                    if str(word).lower().encode() not in m.raw.lower():
                        continue
                uids.append(m.uid)
            self.send("* SEARCH " + " ".join(map(str, uids)))
            self.send("%s OK SEARCH completed" % tag)
        elif sub == "STORE":
            wanted = uidset(toks[0], b.msgs)
            idx = 1
            unchanged = None
            if isinstance(toks[idx], tuple):
                unchanged = int(toks[idx][1].split()[1])
                idx += 1
            mode = toks[idx].upper()
            flags = set(toks[idx + 1][1].split())
            modified = []
            for m in b.msgs:
                if m.uid not in wanted:
                    continue
                if unchanged is not None and m.modseq > unchanged:
                    modified.append(m.uid)
                    continue
                if mode.startswith("+"):
                    m.flags |= flags
                elif mode.startswith("-"):
                    m.flags -= flags
                else:
                    m.flags = set(flags)
                b.modseq += 1
                m.modseq = b.modseq
            code = "[MODIFIED %s] " % compress(modified) if modified else ""
            self.send("%s OK %sSTORE completed" % (tag, code))
        elif sub == "EXPUNGE":
            wanted = uidset(toks[0], b.msgs)
            for m in list(b.msgs):
                if m.uid in wanted and "\\Deleted" in m.flags:
                    b.msgs.remove(m)
                    b.modseq += 1
                    b.expunged.append((m.uid, b.modseq))
                    self.send("* VANISHED %d" % m.uid if "QRESYNC" in self.enabled
                              else "* 1 EXPUNGE")
            self.send("%s OK UID EXPUNGE completed" % tag)
        elif sub in ("COPY", "MOVE"):
            wanted = uidset(toks[0], b.msgs)
            dest = self.srv.boxes.get(toks[1])
            if dest is None:
                return self.send("%s NO [TRYCREATE] no such mailbox" % tag)
            src, new = [], []
            for m in list(b.msgs):
                if m.uid in wanted:
                    nm = dest.add(m.raw, m.flags)
                    src.append(m.uid)
                    new.append(nm.uid)
                    if sub == "MOVE":
                        b.msgs.remove(m)
                        b.modseq += 1
                        b.expunged.append((m.uid, b.modseq))
            code = "[COPYUID %d %s %s] " % (dest.uidvalidity, compress(src),
                                            compress(new))
            if sub == "MOVE":
                self.send("* OK %s" % code.strip())
                self.send("* VANISHED %s" % compress(src))
                self.send("%s OK MOVE completed" % tag)
            else:
                self.send("%s OK %sCOPY completed" % (tag, code))
        else:
            self.send("%s BAD unknown UID command" % tag)

    async def idle(self, tag):
        q = asyncio.Queue()
        self.srv.idlers.append(q)
        self.send("+ idling")
        await self.w.drain()
        reader = asyncio.ensure_future(self.r.readline())
        try:
            while True:
                getter = asyncio.ensure_future(q.get())
                done, _ = await asyncio.wait({reader, getter},
                                             return_when=asyncio.FIRST_COMPLETED)
                if getter in done:
                    self.send(getter.result())
                    await self.w.drain()
                else:
                    getter.cancel()
                if reader in done:
                    break
        finally:
            self.srv.idlers.remove(q)
        self.send("%s OK IDLE terminated" % tag)


def make_tls_contexts(tmp_path):
    """Create a self-signed cert for localhost; return (server_ctx, client_ctx)."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]),
                critical=False)
            .sign(key, hashes.SHA256()))
    crt = tmp_path / "cert.pem"
    keyf = tmp_path / "key.pem"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyf.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(crt, keyf)
    client = ssl.create_default_context(cafile=str(crt))
    return server, client
