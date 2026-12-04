# SPDX-License-Identifier: GPL-3.0-or-later
"""SMTP submission (RFC 6409) over smtplib, run in a worker thread."""

import asyncio
import logging
import smtplib
import ssl

from cyletter.core import wire
from cyletter.core.tlsinfo import describe_tls

log = logging.getLogger(__name__)

SECURITY_MODES = ("tls", "starttls", "none")


class SmtpError(Exception):
    pass


class SmtpTemporary(SmtpError):
    """Try again later (connection trouble, 4xx replies)."""


class SmtpPermanent(SmtpError):
    """Do not retry: the server refused the message (5xx, no valid recipient)."""


class InsecureSmtp(SmtpError):
    pass


class _Traced:
    """smtplib with the protocol trace. AUTH and the SASL responses after it
    are logged as "***"; DATA content only as its size."""
    _in_auth = False

    def putcmd(self, cmd, args=""):
        if cmd.upper() == "AUTH":
            self._in_auth = True
            shown = "AUTH %s ***" % (args.split()[0] if args else "")
        elif self._in_auth:
            shown = "*** (SASL response)"
        else:
            shown = ("%s %s" % (cmd, args)).strip()
        if wire.tracing():
            wire.trace(getattr(self, "_host", "?"), "C", shown)
        super().putcmd(cmd, args)

    def getreply(self):
        code, msg = super().getreply()
        if code != 334:
            self._in_auth = False
        if wire.tracing():
            wire.trace(getattr(self, "_host", "?"), "S", "%d %s" % (
                code, msg.decode("utf-8", "replace") if isinstance(msg, bytes) else msg))
        return code, msg

    def data(self, msg):
        if wire.tracing():
            wire.trace(getattr(self, "_host", "?"), "C", "{%d bytes}" % len(msg))
        return super().data(msg)


class _SMTP(_Traced, smtplib.SMTP):
    pass


class _SMTP_SSL(_Traced, smtplib.SMTP_SSL):
    pass


class SmtpSender:
    def __init__(self, host, port=587, *, security="starttls", username=None,
                 password=None, ssl_context=None, allow_insecure=False,
                 timeout=30.0, local_hostname=None, token_provider=None,
                 oauth_mechanism="XOAUTH2", saves_sent_copy=False):
        if security not in SECURITY_MODES:
            raise ValueError("security must be one of %s" % (SECURITY_MODES,))
        if security == "none" and not allow_insecure:
            raise InsecureSmtp("plaintext SMTP needs allow_insecure=True")
        self.host, self.port, self.security = host, port, security
        self.username, self.password = username, password
        self.allow_insecure = allow_insecure
        self._ctx = ssl_context
        self.timeout, self.local_hostname = timeout, local_hostname
        # token_provider(force=False) -> access token; runs in the worker thread
        self.token_provider, self.oauth_mechanism = token_provider, oauth_mechanism
        self.saves_sent_copy = saves_sent_copy

    def _auth_oauth(self, smtp):
        from cyletter.core.oauth.sasl import ABORT, initial_response
        mech = self.oauth_mechanism
        if mech not in smtp.esmtp_features.get("auth", "").upper().split():
            raise SmtpPermanent("server does not offer %s" % mech)
        for force in (False, True):
            first = initial_response(mech, self.username,
                                     self.token_provider(force), self.host,
                                     self.port).decode("ascii")

            def authobject(challenge=None, _first=first):
                return _first if challenge is None else ABORT[mech].decode("ascii")
            try:
                smtp.auth(mech, authobject)
                log.info("%s: logged in as %r (%s)", self.host, self.username, mech)
                return
            except smtplib.SMTPAuthenticationError:
                if force:
                    raise                   # a fresh token was refused too
                log.info("%s: token refused, retrying with a fresh one", self.host)

    def send_sync(self, mail_from, rcpts, raw: bytes) -> dict:
        """Send one message; return ``{rcpt: (code, reason)}`` for refused ones."""
        ctx = self._ctx or ssl.create_default_context()
        smtp = None
        log.info("connecting to SMTP %s:%d (%s)", self.host, self.port, self.security)
        try:
            if self.security == "tls":
                smtp = _SMTP_SSL(self.host, self.port, timeout=self.timeout,
                                 context=ctx, local_hostname=self.local_hostname)
            else:
                smtp = _SMTP(self.host, self.port, timeout=self.timeout,
                             local_hostname=self.local_hostname)
            smtp.ehlo()
            encrypted = self.security == "tls"
            if self.security == "starttls":
                if not smtp.has_extn("starttls"):
                    log.error("%s: server does not offer STARTTLS", self.host)
                    raise InsecureSmtp("server does not offer STARTTLS")
                smtp.starttls(context=ctx)
                smtp.ehlo()
                encrypted = True
            if encrypted:
                log.info("%s: %s", self.host, describe_tls(smtp.sock))
            log.debug("%s: extensions %s", self.host, " ".join(sorted(smtp.esmtp_features)))
            if self.username:
                if not encrypted and not self.allow_insecure:
                    raise InsecureSmtp("refusing to send credentials in clear text")
                if self.token_provider:
                    self._auth_oauth(smtp)
                else:
                    smtp.login(self.username, self.password or "")
                    log.info("%s: logged in as %r with a password", self.host,
                             self.username)
            if raw is None:             # check(): connecting and signing in was all
                log.info("%s: sign-in check passed, nothing sent", self.host)
                return {}
            rcpts = list(rcpts)
            refused = smtp.sendmail(mail_from, rcpts, raw)
            log.info("%s: message accepted, %d recipient(s), %d refused, %d bytes",
                     self.host, len(rcpts), len(refused), len(raw))
            return refused
        except smtplib.SMTPRecipientsRefused as exc:
            raise SmtpPermanent("all recipients refused: %s" % exc.recipients) from exc
        except smtplib.SMTPAuthenticationError as exc:
            raise SmtpPermanent("authentication failed: %s" % exc) from exc
        except smtplib.SMTPResponseException as exc:
            kind = SmtpTemporary if 400 <= exc.smtp_code < 500 else SmtpPermanent
            raise kind("%d %s" % (exc.smtp_code, exc.smtp_error.decode(
                "utf-8", "replace") if isinstance(exc.smtp_error, bytes)
                else exc.smtp_error)) from exc
        except (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError,
                OSError, ssl.SSLError) as exc:
            if isinstance(exc, ssl.SSLCertVerificationError):
                raise SmtpPermanent("certificate rejected: %s" % exc) from exc
            # smtplib's own errors are OSErrors too. One that is not about
            # the link (no AUTH offered, SMTPUTF8 missing) will not go away
            # by itself, and a temporary error would hold the whole outbox.
            if isinstance(exc, smtplib.SMTPException) and not isinstance(
                    exc, smtplib.SMTPServerDisconnected):
                raise SmtpPermanent("not possible with this server: %s" % exc) from exc
            raise SmtpTemporary("connection problem: %s" % exc) from exc
        finally:
            if smtp is not None:
                try:
                    smtp.quit()
                except Exception:
                    pass

    async def check(self):
        """Connect and sign in as for a message, send nothing. Raises what
        `send` would raise for a wrong server, port or password."""
        await asyncio.to_thread(self.send_sync, None, (), None)

    async def send(self, mail_from, rcpts, raw: bytes) -> dict:
        return await asyncio.to_thread(self.send_sync, mail_from, rcpts, raw)
