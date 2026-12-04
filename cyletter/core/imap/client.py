# SPDX-License-Identifier: GPL-3.0-or-later
"""Asyncio IMAP4rev1 client with IDLE, CONDSTORE and QRESYNC."""

import asyncio
import base64
import functools
import logging
import re
import ssl
from dataclasses import dataclass, field

from cyletter.core import wire
from cyletter.core.textsafe import mask_addresses
from cyletter.core.tlsinfo import describe_tls

from . import utf7
from .errors import (ImapCommandError, ImapError, InsecureConnection,
                     ProtocolError)
from .parser import Response, fetch_dict, parse_response, parse_uid_set, quote

MAX_LITERAL = 256 * 1024 * 1024
MAX_COMMAND_BYTES = 1024 * 1024 * 1024      # all literals of one command
LINE_LIMIT = 1024 * 1024
_LITERAL_TAIL = re.compile(rb"\{(\d+)\+?\}$")
SHOWN_LINE = 200        # how much of an offending server line the log keeps
SENSITIVE = ("LOGIN", "AUTHENTICATE")      # traced as the verb only
_LITERAL_MARK = re.compile("\x00(\\d+)\x00")

log = logging.getLogger(__name__)


def _guard(fn):
    """Turn crashes on malformed server data into ProtocolError."""
    @functools.wraps(fn)
    async def wrapper(self, *args, **kwargs):
        try:
            return await fn(self, *args, **kwargs)
        except (ValueError, IndexError, KeyError, TypeError, AttributeError,
                OverflowError) as exc:
            raise self._protocol_error("malformed server response (%s)" %
                                       type(exc).__name__) from exc
    return wrapper


@dataclass
class FolderInfo:
    name: str            # decoded (UTF-8) name
    raw_name: str        # as on the wire (modified UTF-7)
    delimiter: str | None
    attributes: list[str]


@dataclass
class SelectResult:
    exists: int = 0
    uidvalidity: int | None = None
    uidnext: int | None = None
    highestmodseq: int | None = None
    flags: list[str] = field(default_factory=list)
    permanent_flags: list[str] = field(default_factory=list)
    read_only: bool = False
    nomodseq: bool = False
    vanished: list[int] = field(default_factory=list)   # QRESYNC resync
    changed: list[dict] = field(default_factory=list)   # QRESYNC resync


@dataclass
class CommandResult:
    status: str
    text: str
    code: tuple | None
    untagged: list[Response]


class ImapClient:
    def __init__(self, host, port=993, *, security="tls", ssl_context=None,
                 allow_insecure=False, timeout=60.0):
        if security not in ("tls", "starttls", "none"):
            raise ValueError("security must be tls, starttls or none")
        if security == "none" and not allow_insecure:
            raise InsecureConnection("plaintext IMAP needs allow_insecure=True")
        self.host, self.port, self.security = host, port, security
        self._ctx = ssl_context
        self.allow_insecure = allow_insecure
        self._timeout = timeout
        self._reader = self._writer = None
        self._tagno = 0
        self._lock = asyncio.Lock()
        self.capabilities: set[str] = set()
        self.encrypted = False
        self.selected: str | None = None
        self.greeting: Response | None = None
        self.enabled: set[str] = set()
        self._cmd_bytes = 0
        self._last_line = ""

    # -- connection --------------------------------------------------------

    async def connect(self):
        log.info("connecting to %s:%d (%s)", self.host, self.port, self.security)
        try:
            if self.security == "tls":
                ctx = self._ctx or ssl.create_default_context()
                self._reader, self._writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port, ssl=ctx,
                                            server_hostname=self.host,
                                            limit=LINE_LIMIT), self._timeout)
                self.encrypted = True
                self._log_tls()
            else:
                self._reader, self._writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port,
                                            limit=LINE_LIMIT), self._timeout)
        except ssl.SSLCertVerificationError as exc:
            log.error("%s: certificate verification failed: %s", self.host,
                      exc.verify_message or exc)
            raise
        except asyncio.TimeoutError:
            log.error("%s:%d: no connection within %g s", self.host, self.port,
                      self._timeout)
            raise
        except OSError as exc:
            log.error("%s:%d: cannot connect: %s", self.host, self.port, exc)
            raise
        self.greeting = await self._read_response()
        log.info("%s: greeting %s %s", self.host, self.greeting.kind,
                 self.greeting.text[:SHOWN_LINE])
        if self.greeting.kind not in ("OK", "PREAUTH"):
            raise ImapError("server refused connection: %s" % self.greeting.text)
        self._absorb(self.greeting)
        if not self.capabilities:
            await self.capability()
        if self.security == "starttls":
            await self._starttls()
        log.debug("%s: capabilities %s", self.host, " ".join(sorted(self.capabilities)))

    async def _starttls(self):
        if "STARTTLS" not in self.capabilities:
            log.error("%s: server does not offer STARTTLS", self.host)
            raise InsecureConnection("server does not offer STARTTLS")
        await self.command("STARTTLS")
        if getattr(self._reader, "_buffer", b""):
            # Bytes queued behind the STARTTLS reply were sent in clear text; a
            # man in the middle could use them to inject responses after TLS.
            raise self._protocol_error("unexpected data after STARTTLS reply")
        ctx = self._ctx or ssl.create_default_context()
        try:
            await self._writer.start_tls(ctx, server_hostname=self.host)
        except ssl.SSLCertVerificationError as exc:
            log.error("%s: certificate verification failed: %s", self.host,
                      exc.verify_message or exc)
            raise
        self.encrypted = True
        log.info("%s: STARTTLS done", self.host)
        self._log_tls()
        self.capabilities.clear()
        await self.capability()

    def _log_tls(self):
        log.info("%s: %s", self.host, describe_tls(
            self._writer.get_extra_info("ssl_object")))

    def _protocol_error(self, message):
        """A ProtocolError, logged with the last line the server sent."""
        log.error("%s: protocol error: %s; last line: %r", self.host,
                  mask_addresses(message), mask_addresses(self._last_line[:SHOWN_LINE]))
        return ProtocolError(message)

    async def logout(self):
        # OSError covers a lost link and the timeout of a stalled server; the
        # socket is closed whatever LOGOUT did, and the error that brought the
        # caller here is not replaced by one from saying goodbye
        try:
            await self.command("LOGOUT")
        except (ImapError, OSError, asyncio.TimeoutError,
                asyncio.IncompleteReadError):
            pass
        finally:
            await self.close()

    async def close(self):
        if self._writer is not None:
            log.info("%s: disconnected", self.host)
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = self._reader = None

    # -- low level ---------------------------------------------------------

    async def _read_response(self, first_timeout="default") -> Response:
        """Read one response; *first_timeout* None waits forever for it."""
        parts, literals = [], []
        wait = self._timeout if first_timeout == "default" else first_timeout
        while True:
            try:
                line = await asyncio.wait_for(self._reader.readline(), wait)
            except (ValueError, asyncio.LimitOverrunError) as exc:
                raise self._protocol_error("response line too long") from exc
            except asyncio.TimeoutError:
                log.error("%s: no reply within %g s", self.host, wait)
                raise
            wait = self._timeout
            if not line.endswith(b"\r\n"):
                log.warning("%s: connection closed by server", self.host)
                raise ConnectionError("connection closed by server")
            line = line[:-2]
            self._last_line = line[:SHOWN_LINE].decode("latin-1")
            if b"\x00" in line:
                raise self._protocol_error("NUL byte in response")
            m = _LITERAL_TAIL.search(line)
            if m:
                n = int(m.group(1))
                self._cmd_bytes += n
                if n > MAX_LITERAL or self._cmd_bytes > MAX_COMMAND_BYTES:
                    raise self._protocol_error("literal too large: %d" % n)
                try:
                    data = await asyncio.wait_for(
                        self._reader.readexactly(n), self._timeout)
                except asyncio.IncompleteReadError as exc:
                    log.warning("%s: connection closed by server", self.host)
                    raise ConnectionError("connection closed by server") from exc
                literals.append(data)
                parts.append(line[:m.start()].decode("latin-1")
                             + "\x00%d\x00" % (len(literals) - 1))
                continue
            parts.append(line.decode("latin-1"))
            break
        if wire.tracing():
            wire.trace(self.host, "S", _LITERAL_MARK.sub(
                lambda m: "{%d bytes}" % len(literals[int(m.group(1))]), "".join(parts)))
        try:
            return parse_response("".join(parts), literals)
        except ProtocolError as exc:
            self._protocol_error(str(exc))
            raise

    def _next_tag(self):
        self._tagno += 1
        return "E%04d" % self._tagno

    def _absorb(self, resp: Response):
        """Track connection-level state announced by any response."""
        if resp.kind == "CAPABILITY":
            self.capabilities = {str(x).upper() for x in resp.data}
        elif resp.code and resp.code[0] == "CAPABILITY":
            self.capabilities = {str(x).upper() for x in resp.code[1]}
        elif resp.kind == "ENABLED":
            self.enabled |= {str(x).upper() for x in resp.data}

    async def command(self, name, *args) -> CommandResult:
        """Run one command. ``str`` args are sent verbatim, ``bytes`` as literals."""
        async with self._lock:
            return await self._command(name, *args)

    async def _command(self, name, *args, on_continuation=None, sasl_abort=None):
        self._cmd_bytes = 0
        tag = self._next_tag()
        line = "%s %s" % (tag, name)
        untagged: list[Response] = []
        literal_plus = "LITERAL+" in self.capabilities
        if wire.tracing():
            self._trace_command(tag, name, args)
        for arg in args:
            if isinstance(arg, bytes):
                marker = "{%d%s}" % (len(arg), "+" if literal_plus else "")
                self._writer.write((line + " " + marker + "\r\n").encode("latin-1"))
                await self._writer.drain()
                if not literal_plus:
                    await self._await_continuation(tag, untagged)
                self._writer.write(arg)
                line = ""
            else:
                # also after a literal, where the line restarts empty: the
                # space separates this argument from the literal's last byte
                line = line + " " + arg
        self._writer.write((line + "\r\n").encode("latin-1"))
        await self._writer.drain()
        if on_continuation is not None:
            await self._await_continuation(tag, untagged)
            if wire.tracing():
                wire.trace(self.host, "C", "*** (SASL response)")
            self._writer.write(on_continuation + b"\r\n")
            await self._writer.drain()
        return await self._finish(tag, untagged, sasl_abort=sasl_abort)

    async def _await_continuation(self, tag, untagged):
        while True:
            resp = await self._read_response()
            if resp.kind == "CONTINUE":
                return
            if resp.tag == tag:
                raise ImapCommandError(resp.kind, resp.text, resp.code)
            self._absorb(resp)
            untagged.append(resp)

    async def _finish(self, tag, untagged, first=None, sasl_abort=None):
        detail = ""
        while True:
            if first is not None:
                resp, first = await first, None
            else:
                resp = await self._read_response()
            if resp.kind == "CONTINUE" and sasl_abort is not None and not detail:
                # a failed SASL attempt: the server explains, we acknowledge
                detail = self._sasl_detail(resp.text) or "no detail"
                if wire.tracing():
                    wire.trace(self.host, "C", "(SASL abort)")
                self._writer.write(sasl_abort + b"\r\n")
                await self._writer.drain()
                continue
            if resp.tag is None and resp.kind != "CONTINUE":
                self._absorb(resp)
                untagged.append(resp)
            elif resp.tag == tag:
                self._absorb(resp)
                if resp.kind != "OK":
                    text = resp.text + (" (%s)" % detail if detail else "")
                    raise ImapCommandError(resp.kind, text, resp.code)
                return CommandResult(resp.kind, resp.text, resp.code, untagged)
            else:
                raise self._protocol_error("unexpected response: %r" % (resp,))

    def _trace_command(self, tag, name, args):
        if name in SENSITIVE:
            mech = args[0].split()[0] if name == "AUTHENTICATE" and args \
                and isinstance(args[0], str) else ""
            text = " ".join(x for x in (tag, name, mech, "***") if x)
        else:
            text = " ".join([tag, name] + [
                "{%d bytes}" % len(a) if isinstance(a, bytes) else a for a in args])
        wire.trace(self.host, "C", text)

    # -- session -----------------------------------------------------------

    @_guard
    async def capability(self):
        await self.command("CAPABILITY")
        return self.capabilities

    async def login(self, user, password):
        self._require_secure()
        if "LOGINDISABLED" in self.capabilities:
            log.error("%s: server has disabled LOGIN", self.host)
            raise ImapError("server has disabled LOGIN")
        try:
            res = await self.command("LOGIN", _arg(user), _arg(password))
        except ImapCommandError as exc:
            log.warning("%s: login as %r refused (LOGIN): %s", self.host, user, exc)
            raise
        log.info("%s: logged in as %r (LOGIN)", self.host, user)
        await self._after_auth(res)

    async def authenticate(self, mechanism, initial: bytes, abort=b"*", *, user=None):
        """SASL with a single client response (PLAIN, XOAUTH2, OAUTHBEARER).

        If the server answers with a further challenge the attempt failed; it
        is acknowledged with ``abort`` and the final NO is raised. *user* only
        names the account in the log.
        """
        self._require_secure()
        b64 = base64.b64encode(initial)
        who = "" if user is None else " as %r" % user
        try:
            async with self._lock:
                if "SASL-IR" in self.capabilities:
                    res = await self._command(
                        "AUTHENTICATE", "%s %s" % (mechanism, b64.decode("ascii")),
                        sasl_abort=abort)
                else:
                    res = await self._command(
                        "AUTHENTICATE", mechanism, on_continuation=b64,
                        sasl_abort=abort)
        except ImapCommandError as exc:
            log.warning("%s: login%s refused (%s): %s", self.host, who, mechanism, exc)
            raise
        log.info("%s: logged in%s (%s)", self.host, who, mechanism)
        await self._after_auth(res)

    async def authenticate_oauth(self, user, token, mechanism="XOAUTH2"):
        """Sign in with a bearer token (XOAUTH2 or OAUTHBEARER)."""
        from cyletter.core.oauth.sasl import ABORT, initial_response
        if "AUTH=" + mechanism not in self.capabilities:
            raise ImapError("server does not offer %s" % mechanism)
        await self.authenticate(
            mechanism, initial_response(mechanism, user, token, self.host,
                                        self.port), abort=ABORT[mechanism], user=user)

    @staticmethod
    def _sasl_detail(text):
        """The server's base64 JSON error challenge, shortened and made printable."""
        try:
            raw = base64.b64decode(text.strip(), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return ""
        return "".join(c if c.isprintable() else "?" for c in raw)[:300]

    async def authenticate_plain(self, user, password):
        await self.authenticate(
            "PLAIN", b"\x00" + user.encode() + b"\x00" + password.encode(), user=user)

    async def _after_auth(self, res):
        """Capabilities may change after login; re-ask unless the server told us."""
        if not any(r.kind == "CAPABILITY" for r in res.untagged) \
                and not (res.code and res.code[0] == "CAPABILITY"):
            await self.capability()

    def _require_secure(self):
        if not self.encrypted and not self.allow_insecure:
            raise InsecureConnection("refusing to send credentials in clear text")

    async def ensure_capabilities(self):
        if not self.capabilities:
            await self.capability()

    async def enable(self, *caps):
        # once per connection: what is enabled stays enabled
        caps = [c for c in caps if c.upper() in self.capabilities
                and c.upper() not in self.enabled]
        if caps and "ENABLE" in self.capabilities:
            before = set(self.enabled)
            await self.command("ENABLE", " ".join(caps))
            if self.enabled != before:
                log.info("%s: enabled %s", self.host, " ".join(sorted(self.enabled)))

    # -- mailboxes ---------------------------------------------------------

    @_guard
    async def list_folders(self, reference="", pattern="*"):
        res = await self.command("LIST", quote(reference) , quote(pattern))
        out = []
        for r in res.untagged:
            if r.kind == "LIST" and len(r.data) >= 3:
                attrs, delim, name = r.data[0], r.data[1], r.data[2]
                if isinstance(name, bytes):
                    name = name.decode("latin-1")
                out.append(FolderInfo(utf7.decode(name), name, delim,
                                      [str(a) for a in attrs]))
        return out

    @_guard
    async def select(self, mailbox, *, readonly=False, qresync=None,
                     encoded=False):
        """SELECT/EXAMINE. *qresync* = (uidvalidity, highestmodseq) to resync.

        Mailbox names are decoded text unless *encoded*: then *mailbox* is the
        name as the server sent it (FolderInfo.raw_name) and goes out as is.
        """
        cmd = "EXAMINE" if readonly else "SELECT"
        extra = ""
        if "CONDSTORE" in self.capabilities and "CONDSTORE" not in self.enabled \
                and "QRESYNC" not in self.enabled:
            extra = " (CONDSTORE)"
        if qresync is not None:
            if "QRESYNC" not in self.enabled:
                raise ImapError("QRESYNC not enabled; call enable('QRESYNC')")
            extra = " (QRESYNC (%d %d))" % qresync
        res = await self.command(cmd, _mailbox(mailbox, encoded),
                                 *([extra.strip()] if extra else []))
        sel = SelectResult(read_only=readonly)
        for r in res.untagged:
            if r.kind == "EXISTS":
                sel.exists = r.number
            elif r.kind == "FLAGS" and r.data:
                sel.flags = [str(f) for f in r.data[0]]
            elif r.kind == "VANISHED" and len(r.data) >= 2:
                sel.vanished += parse_uid_set(str(r.data[1]))
            elif r.kind == "FETCH" and r.data:
                sel.changed.append(fetch_dict(r.data[0]))
            elif r.kind == "OK" and r.code:
                self._select_code(sel, r.code)
        if res.code:
            self._select_code(sel, res.code)
            sel.read_only = sel.read_only or res.code[0] == "READ-ONLY"
        self.selected = mailbox
        return sel

    @staticmethod
    def _select_code(sel, code):
        name, args = code
        if name == "UIDVALIDITY":
            sel.uidvalidity = int(args[0])
        elif name == "UIDNEXT":
            sel.uidnext = int(args[0])
        elif name == "HIGHESTMODSEQ":
            sel.highestmodseq = int(args[0])
        elif name == "NOMODSEQ":
            sel.nomodseq = True
        elif name == "PERMANENTFLAGS":
            sel.permanent_flags = [str(f) for f in args[0]]

    async def close_mailbox(self):
        await self.command("CLOSE")
        self.selected = None

    async def noop(self):
        return (await self.command("NOOP")).untagged

    # -- messages ----------------------------------------------------------

    @_guard
    async def uid_search(self, criteria="ALL"):
        res = await self.command("UID SEARCH", criteria)
        uids: list[int] = []
        for r in res.untagged:
            if r.kind == "SEARCH":
                uids += [int(x) for x in r.data if isinstance(x, str) and x.isdigit()]
        return uids

    @_guard
    async def uid_fetch(self, uids, items, *, changed_since=None,
                        vanished=False):
        """Return ``{uid: {ITEM: value}}``. *uids* is a set string like "1:*"."""
        mods = ""
        if changed_since is not None:
            mods = " (CHANGEDSINCE %d%s)" % (changed_since,
                                             " VANISHED" if vanished else "")
        res = await self.command("UID FETCH", "%s (%s)%s" % (uids, items, mods))
        out: dict[int, dict] = {}
        for r in res.untagged:
            if r.kind == "FETCH" and r.data:
                d = fetch_dict(r.data[0])
                if "UID" in d:
                    out[int(d["UID"])] = d
        self.last_vanished = [u for r in res.untagged if r.kind == "VANISHED"
                              and len(r.data) >= 2
                              for u in parse_uid_set(str(r.data[1]))]
        return out

    async def uid_store(self, uids, mode, flags, *, unchanged_since=None):
        """*mode* is "+FLAGS", "-FLAGS" or "FLAGS"; returns raw result."""
        mods = "" if unchanged_since is None else \
            "(UNCHANGEDSINCE %d) " % unchanged_since
        return await self.command(
            "UID STORE", "%s %s%s.SILENT (%s)" % (uids, mods, mode, " ".join(flags)))

    async def uid_copy(self, uids, mailbox, *, encoded=False):
        return await self.command("UID COPY", uids, _mailbox(mailbox, encoded))

    async def uid_move(self, uids, mailbox, *, encoded=False):
        if "MOVE" in self.capabilities:
            return await self.command("UID MOVE", uids,
                                      _mailbox(mailbox, encoded))
        await self.uid_copy(uids, mailbox, encoded=encoded)
        await self.uid_store(uids, "+FLAGS", ["\\Deleted"])
        return await self.uid_expunge(uids)

    @_guard
    async def append(self, mailbox, raw: bytes, flags=(), internaldate=None, *,
                     encoded=False):
        args = [_mailbox(mailbox, encoded)]
        if flags:
            args.append("(%s)" % " ".join(flags))
        if internaldate:
            args.append('"%s"' % internaldate)
        args.append(raw)
        res = await self.command("APPEND", *args)
        if res.code and res.code[0] == "APPENDUID":
            return int(res.code[1][0]), int(res.code[1][1])
        return None

    async def expunge(self):
        return await self.command("EXPUNGE")

    async def uid_expunge(self, uids):
        """Expunge only *uids*. Plain EXPUNGE would also remove unrelated
        \\Deleted messages, so servers without UIDPLUS are refused."""
        if "UIDPLUS" not in self.capabilities:
            raise ImapError("server lacks UIDPLUS; refusing unsafe EXPUNGE")
        return await self.command("UID EXPUNGE", uids)

    # -- IDLE --------------------------------------------------------------

    async def idle_wait(self, timeout=29 * 60):
        """Enter IDLE; return untagged events when one arrives or on timeout."""
        if "IDLE" not in self.capabilities:
            raise ImapError("server does not support IDLE")
        async with self._lock:
            tag = self._next_tag()
            if wire.tracing():
                wire.trace(self.host, "C", "%s IDLE" % tag)
            self._writer.write(("%s IDLE\r\n" % tag).encode())
            await self._writer.drain()
            events: list[Response] = []
            await self._await_continuation(tag, events)
            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout
            pending = None
            while not events:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                if pending is None:
                    pending = asyncio.ensure_future(
                        self._read_response(first_timeout=None))
                done, _ = await asyncio.wait({pending}, timeout=remaining)
                if not done:
                    break
                resp, pending = pending.result(), None
                if resp.tag is None and resp.kind != "CONTINUE":
                    self._absorb(resp)
                    events.append(resp)
                else:
                    raise self._protocol_error("IDLE ended by server: %r" % (resp,))
            if wire.tracing():
                wire.trace(self.host, "C", "DONE")
            self._writer.write(b"DONE\r\n")
            await self._writer.drain()
            res = await self._finish(tag, events, first=pending)
            return res.untagged


def _arg(s: str):
    q = quote(s)
    return q


def _mailbox(mailbox: str, encoded: bool):
    """Mailbox argument: a quoted string, or bytes to send as a literal.

    A name the server listed (*encoded*) was read as latin-1, one character
    per byte, so it goes back as latin-1 too: the same bytes the server sent,
    even when they are raw 8-bit and not modified UTF-7.
    """
    q = quote(_wire(mailbox, encoded))
    if encoded and isinstance(q, bytes):
        try:
            return mailbox.encode("latin-1")
        except UnicodeEncodeError:
            pass                        # not a listed name after all
    return q


def _wire(mailbox: str, encoded: bool) -> str:
    """Mailbox name for the wire: modified UTF-7, unless it already is."""
    return mailbox if encoded else utf7.encode(mailbox)
