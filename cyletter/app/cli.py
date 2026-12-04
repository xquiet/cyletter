# SPDX-License-Identifier: GPL-3.0-or-later
"""Headless command-line front end: init, account, sync, older, folders, list, show, search."""

import argparse
import asyncio
import contextlib
import fcntl
import getpass
import logging
import os
import platform
import socket
import ssl
import sys
import time
import webbrowser
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser

import cyletter
from cyletter.core.oauth import OAuthError
from cyletter.core.imap import ImapClient, ImapCommandError, ImapError, utf7
from cyletter.core.textsafe import mask_addresses, strip_controls
from cyletter.core.store import Archive, ArchiveError, WrongPassphrase, local
from cyletter.core.mime import (ComposeError, Draft, build_message, make_forward,
                              make_reply, render_message)
from cyletter.core.smtp import SmtpError, SmtpSender, describe_wait, send_outbox
from cyletter.core.sync import WINDOW, ActionError, actions, fetch_older, sync_account

from .config import (LOG_LEVELS, SYNC_AFTER_CHANGE, AccountConfig, ConfigError, Paths,
                     check_delay,
                     load_accounts, load_preferences, save_accounts, save_preferences)
from .logsetup import (choose_level, log_file, register_secret, run_async,
                       setup_logging)
from .secrets import KeyringStore, RedactingStore, SecretError

log = logging.getLogger(__name__)


class CliError(Exception):
    pass


def explain_connection_error(exc, host):
    """Words for the user when *host* could not be reached, or None when
    *exc* is not a connection problem. The raw text ("[Errno -5] No address
    associated with hostname") says neither which server nor what to do."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return ("the server %s did not prove its identity (%s). cyletter did not "
                "connect and sent no password. If it is your own server, start "
                "cyletter with CYLETTER_CAFILE=/path/to/its-ca.pem"
                % (host, exc.verify_message or "certificate check failed"))
    if isinstance(exc, socket.gaierror):
        return ("cannot find the server %s: there is no network, or the "
                "server name is wrong" % host)
    if isinstance(exc, ConnectionRefusedError):
        return ("the server %s refused the connection: it is down, or the "
                "port is wrong" % host)
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "the server %s did not answer in time" % host
    if isinstance(exc, (ConnectionError, ssl.SSLError)):
        return "the connection to %s broke: %s" % (host, exc)
    return None


class App:
    def __init__(self, paths, secrets, prompt=getpass.getpass, out=print,
                 opener=None):
        self.paths, self._prompt = paths, prompt
        # every secret read or stored is kept out of the log
        self.secrets = secrets if isinstance(secrets, RedactingStore) \
            else RedactingStore(secrets)
        self.opener = opener or webbrowser.open
        # The window syncs often (after every action): with this set, the
        # IMAP connection of an account is kept between syncs instead of
        # connecting and signing in again each time. Only for an App whose
        # coroutines all run on one long-lived event loop.
        self.keep_connections = False
        self._kept = {}                 # account name -> (client, loop, when)
        # Everything printed may come from a hostile mail or server: no terminal
        # escape sequences or control characters get through.
        self.out = lambda text="": out(strip_controls(text))

    def prompt(self, text):
        """Ask for a secret. Without a terminal there is nobody to ask: say
        so, instead of ending as an internal error."""
        try:
            return self._prompt(text)
        except EOFError:
            raise CliError("%s cannot be asked for here (no terminal); set "
                           "CYLETTER_PASSPHRASE or CYLETTER_IMAP_PASSWORD, or use "
                           "the option that takes it"
                           % text.strip().rstrip(":")) from None

    def passphrase(self, confirm=False):
        pw = os.environ.get("CYLETTER_PASSPHRASE")
        if pw is None:
            pw = self.secrets.get("archive")
        if pw is None:
            pw = self.prompt("Archive passphrase: ")
            if confirm and self.prompt("Repeat passphrase: ") != pw:
                raise CliError("passphrases differ")
        if not pw:
            raise CliError("empty passphrase refused")
        register_secret(pw)
        return pw

    ARCHIVE_WAIT = 60.0

    def open_archive(self):
        if not self.paths.archive.exists():
            raise CliError("no archive; run 'cyletter init' first")
        try:
            # Background work (a sync, a command) can wait out a long write
            # of another connection, such as an import in the window, where
            # the default 5 s ended in "database is locked".
            return Archive.open(self.paths.archive, self.passphrase(),
                                wait=self.ARCHIVE_WAIT)
        except WrongPassphrase:
            raise CliError("wrong passphrase") from None

    # -- commands ----------------------------------------------------------

    def init(self, remember=False):
        if self.paths.archive.exists():
            raise CliError("archive already exists: %s" % self.paths.archive)
        pw = self.passphrase(confirm=True)
        self.create_archive(pw)
        if remember:
            self.secrets.set("archive", pw)
        self.out("created %s" % self.paths.archive)

    def create_archive(self, passphrase):
        """Make the profile archive (`cyletter init`, or the window's first run)."""
        if not passphrase:
            raise CliError("empty passphrase refused")
        register_secret(passphrase)
        self.paths.archive.parent.mkdir(parents=True, exist_ok=True)
        Archive.create(self.paths.archive, passphrase, name="profile").close()
        os.chmod(self.paths.archive, 0o600)
        log.info("profile archive created")

    def account_add(self, cfg: AccountConfig, password=None, client_secret=None,
                    tokens=None):
        """*tokens*: a sign-in already done (the GUI wizard); else done here."""
        cfg.validate()
        accounts = load_accounts(self.paths.config_file)
        if any(a.name == cfg.name for a in accounts):
            raise CliError("account exists: %s" % cfg.name)
        if cfg.auth == "oauth2" and tokens is None:
            tokens = self._oauth_signin(cfg, client_secret)      # nothing saved on failure
        with self.open_archive() as arch:
            if any(kind == "local" and name.casefold() == cfg.name.casefold()
                   for _aid, name, kind in arch.accounts()):
                raise CliError("a local archive already has this name: %s" % cfg.name)
            # an account removed from the config and added again keeps its
            # row and its mail; a second row of that name would hide it
            if arch.find_account(cfg.name) is None:
                arch.add_account(cfg.name, "imap")
        if cfg.auth == "oauth2":
            self._save_oauth(cfg, tokens, client_secret)
        else:
            self.secrets.set("imap:" + cfg.name, password)
        save_accounts(self.paths.config_file, accounts + [cfg])
        log.info("account added: %s sign-in, IMAP %s:%d, %s", cfg.auth, cfg.host,
                 cfg.port, "can send" if cfg.can_send else "cannot send")
        self.out("added account %s" % cfg.name)

    def _account(self, name):
        """``(accounts, the one called name)`` from the config."""
        accounts = load_accounts(self.paths.config_file)
        for acc in accounts:
            if acc.name == name:
                return accounts, acc
        raise CliError("unknown account: %s" % name)

    def account_unsent(self, name) -> int:
        """Messages of this account still in the outbox, not sent yet."""
        with self.open_archive() as arch:
            acc_id = arch.find_account(name)
            if acc_id is None:
                return 0
            return sum(1 for i in arch.outbox_items(acc_id) if i["state"] != "sent")

    def account_remove(self, name, force=False):
        """Forget an account: its settings, its stored password or sign-in,
        and the copy of its mail kept here. The server is not touched.

        Unsent mail in the outbox would be lost with it, so that is refused
        unless *force*."""
        accounts, acc = self._account(name)
        unsent = self.account_unsent(name)
        if unsent and not force:
            raise CliError(
                "%d message(s) of %s wait in the outbox and would be lost; "
                "send or delete them first, or use --force" % (unsent, name))
        with self.open_archive() as arch:
            acc_id = arch.find_account(name)
            lost = len(arch.pending_ops(acc_id)) if acc_id is not None else 0
            if acc_id is not None:
                arch.delete_account(acc_id)
        for key in ("imap:", "oauth:", "oauthsecret:"):
            self.secrets.delete(key + name)
        save_accounts(self.paths.config_file, [a for a in accounts if a is not acc])
        log.info("account removed: %d unsent message(s) and %d queued change(s) "
                 "dropped with it", unsent, lost)
        self.out("removed account %s; its mail stays on the server" % name)
        if unsent or lost:
            self.out("  dropped with it: %d unsent message(s), %d change(s) not "
                     "yet sent to the server" % (unsent, lost))

    def account_password(self, name, password, check=True):
        """Store a new password for an account, after trying it on the
        server (*check*), so a typing mistake is not what gets saved."""
        _accounts, acc = self._account(name)
        if acc.auth != "password":
            raise CliError("account %s signs in with %s, not a password; use "
                           "cyletter account reauth %s" % (name, acc.oauth_provider
                                                         or "OAuth2", name))
        if not password:
            raise CliError("empty password refused")
        register_secret(password)
        if check:
            try:
                # the server that holds the mail decides; a sending server
                # that is down must not keep a right password from being stored
                run_async(self.check_account(acc, password, sending=False))
            except ImapCommandError as exc:
                raise CliError("the server refused this password (%s); nothing "
                               "was changed" % exc) from exc
            except OSError as exc:
                plain = explain_connection_error(exc, acc.host)
                if plain is None:
                    raise
                raise CliError("%s; the password was not tried and nothing was "
                               "changed" % plain) from exc
        self.secrets.set("imap:" + name, password)
        log.info("account password changed%s", "" if check else " (not tried)")
        self.out("password of %s changed" % name)

    EDITABLE = ("host", "username", "port", "security", "allow_insecure", "email",
                "display_name", "smtp_host", "smtp_port", "smtp_security",
                "smtp_username")

    def account_edit(self, name, **changes):
        """Change settings of an account (`EDITABLE`); None leaves one alone.
        Not the name, which ties the account to its mail and its password."""
        accounts, acc = self._account(name)
        changes = {k: v for k, v in changes.items() if v is not None}
        unknown = set(changes) - set(self.EDITABLE)
        if unknown:
            raise CliError("cannot change: %s" % ", ".join(sorted(unknown)))
        if not changes:
            raise CliError("nothing to change; see cyletter account edit --help")
        from dataclasses import replace
        new = replace(acc, **changes)
        new.validate()
        save_accounts(self.paths.config_file,
                      [new if a is acc else a for a in accounts])
        log.info("account edited: %s", ", ".join(sorted(changes)))
        self.out("changed %s of account %s" % (", ".join(sorted(changes)), name))
        return new

    # -- OAuth2 ------------------------------------------------------------

    def _oauth_signin(self, cfg, client_secret, cancel=None):
        from cyletter.core.oauth import authorize
        register_secret(client_secret)
        tokens = authorize(cfg.oauth(), cfg.oauth_client_id, client_secret,
                           login_hint=cfg.username, open_url=self.opener,
                           notify=self.out, ssl_context=self._ssl_context(cfg),
                           cancel=cancel)
        register_secret(tokens.access)
        register_secret(tokens.refresh)
        return tokens

    async def check_account(self, cfg, password=None, tokens=None, sending=True):
        """Connect and sign in with the given credentials, touching nothing.
        Returns the server's capability list; raises on any failure.
        *sending*: also sign in to the SMTP server when the account has one."""
        register_secret(password)       # the wizard's, not stored yet
        if tokens is not None:
            register_secret(tokens.access)
        client = ImapClient(cfg.host, cfg.port, security=cfg.security,
                            allow_insecure=cfg.allow_insecure,
                            ssl_context=self._ssl_context(cfg))
        await client.connect()
        try:
            if cfg.auth == "oauth2":
                await client.authenticate_oauth(cfg.username, tokens.access,
                                                cfg.oauth().mechanism)
            else:
                await client.login(cfg.username, password)
            caps = sorted(client.capabilities)
        finally:
            await client.logout()
        if sending and cfg.can_send:
            # also the server for sending: a wrong one would otherwise show
            # only when the first message does not leave
            user = cfg.smtp_username or cfg.username
            if cfg.auth == "oauth2":
                sender = SmtpSender(
                    cfg.smtp_host, cfg.smtp_port, security=cfg.smtp_security,
                    username=user, ssl_context=self._ssl_context(cfg),
                    token_provider=lambda force=False: tokens.access,
                    oauth_mechanism=cfg.oauth().mechanism)
            else:
                sender = SmtpSender(
                    cfg.smtp_host, cfg.smtp_port, security=cfg.smtp_security,
                    username=user, password=password,
                    allow_insecure=cfg.allow_insecure,
                    ssl_context=self._ssl_context(cfg))
            try:
                await sender.check()
            except SmtpError as exc:
                raise CliError(
                    "reading mail works, sending does not: the SMTP server %s "
                    "(port %d) said: %s" % (cfg.smtp_host, cfg.smtp_port, exc)) from exc
        return caps

    def _save_oauth(self, cfg, tokens, client_secret):
        self.secrets.set("oauth:" + cfg.name, tokens.dumps())
        if client_secret is not None:
            if client_secret:
                self.secrets.set("oauthsecret:" + cfg.name, client_secret)
            else:
                self.secrets.delete("oauthsecret:" + cfg.name)

    def account_reauth(self, name, client_secret=None):
        _accounts, acc = self._account(name)
        if acc.auth != "oauth2":
            raise CliError("account %s uses a password" % name)
        if client_secret is None:
            client_secret = self.secrets.get("oauthsecret:" + name) or ""
        self._save_oauth(acc, self._oauth_signin(acc, client_secret), client_secret)
        self.out("signed in %s" % name)

    def token_manager(self, acc):
        from cyletter.core.oauth import TokenManager
        return TokenManager(
            acc.oauth(), acc.oauth_client_id,
            self.secrets.get("oauthsecret:" + acc.name) or "", self.secrets,
            "oauth:" + acc.name, ssl_context=self._ssl_context(acc),
            hint="Run: cyletter account reauth %s" % acc.name)

    async def _login(self, client, acc):
        if acc.auth != "oauth2":
            password = self.secrets.get("imap:" + acc.name)
            if password is None:
                raise CliError("no stored password for %s; enter it in File > "
                               "Accounts... or with: cyletter account password %s"
                               % (acc.name, acc.name))
            return await client.login(acc.username, password)
        tm, mech = self.token_manager(acc), acc.oauth().mechanism
        token = await asyncio.to_thread(tm.access_token)
        try:
            await client.authenticate_oauth(acc.username, token, mech)
        except ImapCommandError:
            # revoked or expired early: one retry with a freshly refreshed token
            token = await asyncio.to_thread(tm.access_token, True)
            await client.authenticate_oauth(acc.username, token, mech)

    def account_list(self):
        for a in load_accounts(self.paths.config_file):
            self.out("%s  %s@%s:%d  %s%s" % (
                a.name, a.username, a.host, a.port, a.security,
                "  oauth2/" + a.oauth_provider if a.auth == "oauth2" else ""))

    @contextlib.contextmanager
    def _sync_lock(self):
        """One sync of a profile at a time, across processes (the window and
        an `cyletter sync` from cron): two of them sending the outbox could
        deliver a message twice. The lock is on a file beside the archive
        and goes away with the process that holds it."""
        path = str(self.paths.archive) + ".lock"
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise CliError("another cyletter is syncing this profile; try "
                               "again when it has finished") from None
            yield
        finally:
            os.close(fd)                # closing releases the lock

    async def sync(self, names=None, quick=False):
        """Sync the accounts. *quick*: only what the queued work needs: send
        what is due, push the changes, and pull the folders they touch plus
        the inbox; an account with nothing queued is not even contacted."""
        accounts = load_accounts(self.paths.config_file)
        if names:
            missing = set(names) - {a.name for a in accounts}
            if missing:
                raise CliError("unknown account: %s" % ", ".join(sorted(missing)))
            accounts = [a for a in accounts if a.name in names]
        if not accounts:
            raise CliError("no accounts configured")
        # One account that cannot sync (server down, wrong password) does not
        # keep the others from syncing; its error is raised when all are done.
        first_error = None
        with self._sync_lock(), self.open_archive() as arch:
            for n, acc in enumerate(accounts):
                try:
                    await self._sync_one(arch, acc, quick)
                except Exception as exc:
                    plain = explain_connection_error(exc, acc.host)
                    if isinstance(exc, ImapCommandError) and exc.code \
                            and str(exc.code[0]).upper() == "AUTHENTICATIONFAILED":
                        plain = ("the server %s refused the sign-in. If the "
                                 "password changed, enter the new one in File > "
                                 "Accounts... or with: cyletter account password %s"
                                 % (acc.host, acc.name))
                    if plain is not None:   # same failure, in the user's words
                        log.warning("account %r: %s: %s", acc.name,
                                    type(exc).__name__, mask_addresses(exc))
                        failed = CliError("account %s: %s" % (acc.name, plain))
                        failed.__cause__ = exc
                        exc = failed
                    if first_error is None:
                        first_error = exc
                    if len(accounts) > 1:
                        log.error("account %r: sync failed: %s: %s", acc.name,
                                  type(exc).__name__, mask_addresses(exc))
                        self.out("[%s] sync failed: %s" % (
                            acc.name, strip_controls(str(exc))))
        if first_error is not None:
            raise first_error

    async def _sync_one(self, arch, acc, quick=False):
        acc_id = arch.find_account(acc.name)
        if acc_id is None:
            acc_id = arch.add_account(acc.name, "imap")
        if quick and not self._has_work(arch, acc, acc_id):
            log.debug("account %r: nothing queued, quick sync skips it", acc.name)
            return
        await self._send_one(arch, acc, acc_id)
        results = await self._with_connection(
            acc, lambda client: sync_account(arch, acc_id, client,
                                             changed_only=quick))
        if results.push is not None and (results.push.done or results.push.dropped):
            self.out("  pushed %d change(s)" % results.push.done)
            for kind, reason in results.push.dropped:
                self.out("  dropped %s change: %s" % (kind, reason))
        for path in results.pruned:
            self.out("  %-30s removed: the server no longer has it" % path)
        for name, r in sorted(results.items()):
            if r.error:
                self.out("  %-30s skipped: %s" % (name, r.error))
                continue
            self.out("  %-30s +%d -%d ~%d%s" % (
                name, r.added, r.removed, r.flags_changed,
                "  (reset)" if r.reset else ""))

    KEEP_SECONDS = 240      # an idle kept connection older than this is not trusted

    async def _imap(self, acc):
        """A connected, logged-in ImapClient for *acc*: the one kept from
        the last sync when it still answers, else a new one."""
        kept = self._kept.pop(acc.name, None)
        if kept is not None:
            client, loop, when = kept
            if loop is asyncio.get_running_loop() \
                    and time.monotonic() - when < self.KEEP_SECONDS:
                try:
                    await client.noop()
                    client.reused = True
                    log.info("account %r: connection reused", acc.name)
                    return client
                except (ImapError, OSError, asyncio.TimeoutError,
                        asyncio.IncompleteReadError) as exc:
                    log.info("account %r: kept connection is gone (%s)",
                             acc.name, type(exc).__name__)
                await self._discard(client)
        client = ImapClient(acc.host, acc.port, security=acc.security,
                            allow_insecure=acc.allow_insecure,
                            ssl_context=self._ssl_context(acc))
        self.out("[%s] connecting to %s:%d (%s)" % (acc.name, acc.host, acc.port,
                                                    acc.security))
        await client.connect()
        try:
            await self._login(client, acc)
        except BaseException:
            await client.close()
            raise
        client.reused = False
        return client

    @staticmethod
    async def _discard(client):
        try:
            await client.close()
        except Exception:               # it is being thrown away
            pass

    async def _release(self, acc, client, ok):
        """Done with *client*: keep it for the next sync, or log out. One
        that saw an error (*ok* False) is never kept: its state is unknown."""
        if ok and self.keep_connections:
            self._kept[acc.name] = (client, asyncio.get_running_loop(),
                                    time.monotonic())
        elif ok:
            await client.logout()
        else:
            await self._discard(client)

    async def close_connections(self, name=None):
        """Log out of the kept connections (of account *name*, or all)."""
        for key in [k for k in self._kept if name in (None, k)]:
            client, loop, _when = self._kept.pop(key)
            if loop is asyncio.get_running_loop():
                await client.logout()

    async def _with_connection(self, acc, work):
        """Run ``await work(client)`` on a connection for *acc*. When a
        reused connection turns out dead in the middle, the work is done
        again once on a new one: every sync step can be repeated."""
        while True:
            client = await self._imap(acc)
            reused, ok = client.reused, False
            try:
                result = await work(client)
                ok = True
                return result
            except (ConnectionError, asyncio.IncompleteReadError):
                if not reused:
                    raise
                log.info("account %r: the reused connection died, connecting "
                         "again", acc.name)
            finally:
                await self._release(acc, client, ok)

    async def fetch_older(self, ref, count=WINDOW):
        """Download up to *count* (None: all) older messages of one folder;
        returns how many arrived."""
        with self.open_archive() as arch:
            # an int is a folder id (the GUI) and nothing else: as text it
            # could also match a folder that happens to be named "7"
            if isinstance(ref, int) and arch.folder_info(ref) is not None:
                fid = ref
            else:
                fid = self._resolve_folder(arch, str(ref))
            info = arch.folder_info(fid)
            if info["kind"] != "imap" or not info["remote_name"]:
                raise CliError("%s is a local folder" % ref)
            if arch.folder_floor(fid) is None:
                self.out("  no older messages on the server")
                return 0
            account = next(n for a, n, _k in arch.accounts()
                           if a == info["account_id"])
            acc = next((a for a in load_accounts(self.paths.config_file)
                        if a.name == account), None)
            if acc is None:
                raise CliError("unknown account: %s" % account)
            res = await self._with_connection(
                acc, lambda client: fetch_older(
                    arch, fid, client, utf7.decode(info["remote_name"]),
                    count=count))
            if res.skipped:
                raise CliError("folder changed on the server; run 'cyletter sync' "
                               "first")
            self.out("  %d older message(s)%s" % (
                res.added, "; more on the server" if arch.folder_floor(fid)
                else ""))
            return res.added

    def _sender(self, acc):
        if not acc.can_send:
            raise CliError("account %s has no email/smtp_host configured" % acc.name)
        user = acc.smtp_username or acc.username
        if acc.auth == "oauth2":
            prov = acc.oauth()
            return SmtpSender(acc.smtp_host, acc.smtp_port,
                              security=acc.smtp_security, username=user,
                              ssl_context=self._ssl_context(acc),
                              token_provider=self.token_manager(acc).access_token,
                              oauth_mechanism=prov.mechanism,
                              saves_sent_copy=prov.saves_sent_copy)
        password = self.secrets.get("smtp:" + acc.name) or \
            self.secrets.get("imap:" + acc.name)
        return SmtpSender(acc.smtp_host, acc.smtp_port, security=acc.smtp_security,
                          username=user, password=password,
                          ssl_context=self._ssl_context(acc),
                          allow_insecure=acc.allow_insecure)

    @staticmethod
    def _has_work(arch, acc, acc_id) -> bool:
        """Something of this account waits for the server: a queued change,
        a Sent copy to file, or mail that is due."""
        if arch.pending_ops(acc_id) or arch.outbox_items(acc_id, state="sent") \
                or arch.outbox_items(acc_id, state="sending"):
            return True
        now = time.time()
        return acc.can_send and any(
            i["send_after"] <= now
            for i in arch.outbox_items(acc_id, state="queued"))

    async def _send_one(self, arch, acc, acc_id):
        if not acc.can_send or not (
                arch.outbox_items(acc_id, state="queued")
                or arch.outbox_items(acc_id, state="sending")):   # left by a dead run
            return
        res = await send_outbox(arch, acc_id, self._sender(acc))
        if res.sent:
            self.out("  sent %d message(s)" % res.sent)
        for oid, reason in res.failed:
            self.out("  outbox #%d FAILED: %s" % (oid, reason))
        for oid, reason in res.warnings:
            self.out("  outbox #%d warning: %s" % (oid, reason))
        if res.deferred:
            self.out("  sending deferred: %s" % res.deferred)
        if res.held:
            first = min(t for _oid, t in res.held)
            self.out("  %d message(s) held; next can go out in %s" % (
                len(res.held), describe_wait(first - time.time())))

    def _ssl_context(self, acc):
        cafile = os.environ.get("CYLETTER_CAFILE")
        return ssl.create_default_context(cafile=cafile) if cafile else None

    def folders(self):
        with self.open_archive() as arch:
            for aid, name, _ in arch.accounts():
                for fid, path, su, count in arch.folder_paths(aid):
                    self.out("%4d  %s/%s  [%d]%s" % (
                        fid, name, path, count, "  (%s)" % su if su else ""))

    def _resolve_folder(self, arch, ref):
        for aid, name, _ in arch.accounts():
            for fid, path, _, _ in arch.folder_paths(aid):
                if ref in (str(fid), path, "%s/%s" % (name, path)):
                    return fid
        # "inbox" for INBOX: taken when exactly one folder matches that way
        want = str(ref).casefold()
        loose = [fid for aid, name, _ in arch.accounts()
                 for fid, path, _, _ in arch.folder_paths(aid)
                 if want in (path.casefold(), ("%s/%s" % (name, path)).casefold())]
        if len(loose) == 1:
            return loose[0]
        raise CliError("no such folder: %s (cyletter folders lists them)" % ref)

    def list_messages(self, ref):
        with self.open_archive() as arch:
            fid = self._resolve_folder(arch, ref)
            for mid, uid, date, subject, sender, flags, att in \
                    arch.list_messages(fid):
                when = datetime.fromtimestamp(date, timezone.utc).strftime(
                    "%Y-%m-%d %H:%M") if date else "-"
                mark = "N" if "\\Seen" not in flags.split() else " "
                self.out("%6d %s%s %s  %-25.25s  %s" % (
                    mid, mark, "@" if att else " ", when, sender, subject))
            if arch.folder_floor(fid) is not None:
                self.out("(older messages are still on the server: "
                         "cyletter older %s)" % ref)

    def show(self, message_id):
        with self.open_archive() as arch:
            row = arch.message_row(message_id)
            if row is None:
                raise CliError("no such message: %d" % message_id)
            msg = BytesParser(policy=policy.default).parsebytes(
                arch.raw_message(message_id))
            for h in ("From", "To", "Cc", "Date", "Subject"):
                if msg[h]:
                    self.out("%s: %s" % (h, msg[h]))
            self.out("")
            part = msg.get_body(preferencelist=("plain", "html"))
            self.out(part.get_content() if part is not None else "(no text body)")

    def act(self, what, message_id, folder=None):
        with self.open_archive() as arch:
            if arch.message_row(message_id) is None:
                raise CliError("no such message: %d" % message_id)
            if what == "read":
                actions.mark_read(arch, message_id)
            elif what == "unread":
                actions.mark_read(arch, message_id, read=False)
            elif what == "flag":
                actions.mark_flagged(arch, message_id)
            elif what == "unflag":
                actions.mark_flagged(arch, message_id, flagged=False)
            elif what == "delete":
                self.out(actions.delete_message(arch, message_id))
            elif what == "move":
                # asking for the move on the command line is the confirmation
                outcome = actions.move_message(
                    arch, message_id, self._resolve_folder(arch, folder),
                    remove_from_server=True)
                if outcome:
                    self.out("moved to the local archive; server copy %s" % outcome)
            elif what == "copy":
                self.out(actions.copy_message(arch, message_id,
                                              self._resolve_folder(arch, folder)))
            n = len(arch.pending_ops())
            if n:
                self.out("%d change(s) waiting for 'cyletter sync'" % n)

    # -- local archives ----------------------------------------------------

    def local_list(self):
        with self.open_archive() as arch:
            if not local.local_archives(arch):
                self.out("no local archives (cyletter local create NAME makes one)")
            for aid, name in local.local_archives(arch):
                paths = arch.folder_paths(aid)
                self.out("%s  %d folder(s), %d message(s)" % (
                    name, len(paths), sum(p[3] for p in paths)))

    def local_create(self, name):
        if any(a.name.casefold() == str(name).casefold()
               for a in load_accounts(self.paths.config_file)):
            raise CliError("an account already has this name: %s" % name)
        with self.open_archive() as arch:
            local.create(arch, name)
        self.out("created local archive %s" % name)

    def local_mkdir(self, name, path):
        with self.open_archive() as arch:
            fid = local.add_path(arch, local.find(arch, name), path)
        self.out("created folder %d  %s/%s" % (fid, name, path))

    def local_rename(self, name, new, folder=None):
        """Rename local archive *name*, or its folder *folder* (a path)."""
        if folder is None and any(a.name.casefold() == str(new).casefold()
                                  for a in load_accounts(self.paths.config_file)):
            raise CliError("an account already has this name: %s" % new)
        with self.open_archive() as arch:
            aid = local.find(arch, name)
            if folder is None:
                local.rename(arch, aid, new)
            else:
                local.rename_folder(arch, local.find_folder(arch, aid, folder), new)
        self.out("renamed %s to %s" % (folder or name, new))

    def local_delete(self, name, folder=None, yes=False):
        """Delete local archive *name*, or its folder *folder*, for good."""
        with self.open_archive() as arch:
            aid = local.find(arch, name)
            fid = None if folder is None else local.find_folder(arch, aid, folder)
            folders, messages = local.contents(arch, account_id=aid, folder_id=fid)
            what = "%s/%s" % (name, folder) if folder else name
            if not yes:
                raise CliError(
                    "%s holds %d folder(s) and %d message(s) that exist only "
                    "here; add --yes to delete them for good"
                    % (what, folders, messages))
            if fid is None:
                local.delete(arch, aid)
            else:
                local.delete_folder(arch, fid)
        self.out("deleted %s: %d folder(s), %d message(s)" % (what, folders, messages))

    def local_inspect(self, source, folder=None, passphrase=None):
        """List what an archive file holds, read-only; *folder* lists its mail."""
        if not os.path.isfile(source):          # before asking for anything
            raise CliError("no such archive file: %s" % source)
        if passphrase is None:
            passphrase = self.prompt("Passphrase of the archive file: ")
        register_secret(passphrase)
        with local.open_readonly(source, passphrase) as arch:
            if folder is not None:
                fid = self._resolve_folder(arch, folder)
                for mid, _uid, date, subject, sender, flags, att in \
                        arch.list_messages(fid):
                    when = datetime.fromtimestamp(date, timezone.utc).strftime(
                        "%Y-%m-%d %H:%M") if date else "-"
                    mark = "N" if "\\Seen" not in (flags or "").split() else " "
                    self.out("%6d %s%s %s  %-25.25s  %s" % (
                        mid, mark, "@" if att else " ", when, sender, subject))
                return
            for aid, name, kind in arch.accounts():
                self.out("%s (%s)" % (name, kind))
                for _fid, path, _su, count in arch.folder_paths(aid):
                    self.out("  %s/%s  [%d]" % (name, path, count))

    def export_passphrase(self, name=""):
        """Ask twice for the passphrase of an exported archive; never stored."""
        pw = self.prompt("Passphrase for the exported archive: ")
        register_secret(pw)
        local.check_passphrase(pw, name)
        if self.prompt("Repeat passphrase: ") != pw:
            raise CliError("passphrases differ")
        return pw

    def local_export(self, name, dest, passphrase=None):
        """Write local archive *name* to the new encrypted archive file *dest*."""
        with self.open_archive() as arch:
            aid = local.find(arch, name)
            if passphrase is None:
                passphrase = self.export_passphrase(name)
            register_secret(passphrase)
            done = local.export(arch, aid, dest, passphrase)
        self.out("exported %s to %s: %d folder(s), %d message(s)" % (
            name, done.path, done.folders, done.messages))
        return done

    def local_import(self, source, name=None, passphrase=None):
        """Add the local archive(s) of the archive file *source* to the profile."""
        taken = {a.name.casefold() for a in load_accounts(self.paths.config_file)}
        with self.open_archive() as arch:
            if passphrase is None:
                passphrase = self.prompt("Passphrase of the archive file: ")
            register_secret(passphrase)
            with arch.transaction():
                done = local.import_file(arch, source, passphrase, name)
                for d in done:
                    if d.path.casefold() in taken:
                        raise local.NameTaken(
                            "an account already has this name: %s" % d.path)
        for d in done:
            self.out("imported %s: %d folder(s), %d message(s)" % (
                d.path, d.folders, d.messages))
        return done

    # -- composing ---------------------------------------------------------

    def _account_for_send(self, name):
        accounts = [a for a in load_accounts(self.paths.config_file) if a.can_send]
        if name:
            accounts = [a for a in accounts if a.name == name]
        if not accounts:
            raise CliError("no account able to send (set --email and --smtp-host)")
        if len(accounts) > 1:
            raise CliError("several accounts can send; choose with --account")
        return accounts[0]

    def queue_draft(self, arch, acc, draft, delay=None):
        """*delay*: seconds to hold the message; None = the preference."""
        if delay is None:
            delay = load_preferences(self.paths.config_file).default_delay
        check_delay(delay)
        raw, env_from, rcpts = build_message(draft)
        acc_id = arch.find_account(acc.name)
        oid = arch.queue_outgoing(acc_id, env_from, rcpts, raw, draft.subject,
                                  send_after=time.time() + delay)
        if delay:
            self.out("queued as outbox #%d, held for %s; 'cyletter sync' after "
                     "that sends it ('cyletter outbox delete %d' cancels)"
                     % (oid, describe_wait(delay), oid))
        else:
            self.out("queued as outbox #%d; 'cyletter sync' sends it" % oid)
        return oid

    def compose(self, account, to, cc, bcc, subject, body, attach, delay=None):
        acc = self._account_for_send(account)
        files = []
        for path in attach or []:
            with open(path, "rb") as fh:
                files.append((os.path.basename(path), fh.read(), None))
        draft = Draft(from_addr=acc.sender_address(), to=to or [], cc=cc or [],
                      bcc=bcc or [], subject=subject or "", body=body,
                      attachments=files)
        with self.open_archive() as arch:
            self.queue_draft(arch, acc, draft, delay)

    def reply(self, message_id, body, reply_all=False, forward_to=None,
              account=None, delay=None):
        with self.open_archive() as arch:
            if arch.message_row(message_id) is None:
                raise CliError("no such message: %d" % message_id)
            orig = render_message(arch.raw_message(message_id))
            acc = self._account_for_send(account)
            if forward_to is not None:
                draft = make_forward(orig, acc.sender_address())
                draft.to = forward_to
            else:
                draft = make_reply(orig, acc.sender_address(), reply_all=reply_all,
                                   my_addresses=[acc.email])
            if body:
                draft.body = body + draft.body
            self.queue_draft(arch, acc, draft, delay)

    def outbox(self, action=None, outbox_id=None):
        with self.open_archive() as arch:
            if action in ("retry", "delete", "send-now"):
                states = {i["id"]: i["state"] for i in arch.outbox_items()}
                if outbox_id is None:
                    raise CliError("%s needs the number of an outbox entry "
                                   "(cyletter outbox lists them)" % action)
                if outbox_id not in states:
                    raise CliError("no such outbox entry: %s" % outbox_id)
                if action == "delete":
                    if not arch.outbox_drop_waiting(outbox_id):
                        raise CliError(
                            "outbox #%d is %s: too late to delete it"
                            % (outbox_id, "being sent right now"
                               if states[outbox_id] == "sending" else
                               "sent already, only its Sent copy is still to "
                               "be filed"))
                elif action == "send-now":
                    if states[outbox_id] != "queued":
                        raise CliError("outbox #%d is %s, not waiting to be sent"
                                       % (outbox_id, states[outbox_id]))
                    arch.outbox_update(outbox_id, send_after=time.time())
                else:
                    # never a "sent" row: SMTP took it, it only waits for its
                    # Sent copy, and queueing it again would send it twice
                    if states[outbox_id] != "failed":
                        raise CliError("outbox #%d is %s, not failed"
                                       % (outbox_id, states[outbox_id]))
                    arch.outbox_update(outbox_id, state="queued", error="",
                                       send_after=time.time())
            now = time.time()
            if not arch.outbox_items():
                self.out("the outbox is empty")
            for i in arch.outbox_items():
                held = i["state"] == "queued" and i["send_after"] > now
                self.out("#%d  %-6s  %s  to %s%s%s" % (
                    i["id"], "held" if held else i["state"],
                    i["subject"] or "(no subject)", ", ".join(i["rcpts"]),
                    "   [can go out in %s]" % describe_wait(i["send_after"] - now)
                    if held else "",
                    "   [%s]" % i["last_error"] if i["last_error"] else ""))

    def settings(self, delay_send=None, send_delay=None, log_level=None,
                 sync_after_change=None, sync_every=None):
        """Show the preferences; change those given."""
        prefs = load_preferences(self.paths.config_file)
        given = (delay_send, send_delay, log_level, sync_after_change, sync_every)
        if any(v is not None for v in given):
            if sync_after_change is not None:
                prefs.sync_after_change = sync_after_change
            if sync_every is not None:
                prefs.sync_every = sync_every
            if delay_send is not None:
                prefs.delay_send = delay_send
            if send_delay is not None:
                prefs.send_delay = send_delay
            if log_level is not None:
                prefs.log_level = log_level
            save_preferences(self.paths.config_file, prefs)
        self.out("delay_send = %s" % ("true" if prefs.delay_send else "false"))
        self.out("send_delay = %d" % prefs.send_delay)
        self.out("log_level = %s" % prefs.log_level)
        self.out("sync_after_change = %s" % prefs.sync_after_change)
        self.out("sync_every = %d" % prefs.sync_every)

    def attachments(self, message_id, save=None, out_dir=None):
        from cyletter.core.mime import is_risky, safe_name, save_to
        with self.open_archive() as arch:
            if arch.message_row(message_id) is None:
                raise CliError("no such message: %d" % message_id)
            atts = render_message(arch.raw_message(message_id)).attachments
            if save is None:
                for i, a in enumerate(atts, 1):
                    self.out("%d  %s  (%s, %d bytes)%s" % (
                        i, a.name, a.mime, a.size,
                        "  [executable content]" if is_risky(a.name) else ""))
                return
            if not 1 <= save <= len(atts):
                raise CliError("no attachment %d" % save)
            att = atts[save - 1]
            target = os.path.join(out_dir or ".", safe_name(att.name))
            if os.path.lexists(target):
                raise CliError("refusing to overwrite %s" % target)
            self.out("saved " + save_to(att, target))

    def search(self, text):
        with self.open_archive() as arch:
            found = arch.search(text)
            if not found:
                self.out("no messages match")
            for mid in found:
                row = arch.message_row(mid)
                self.out("%6d  %-25.25s  %s" % (mid, row[5], row[4]))


def build_parser():
    p = argparse.ArgumentParser(prog="cyletter",
                                description="cyletter mail client (headless CLI)")
    p.add_argument("--version", action="version",
                   version="cyletter %s" % cyletter.__version__)
    p.add_argument("-v", "--verbose", action="store_true",
                   help="also show the log on stderr")
    p.add_argument("--log-level", type=str.upper, choices=LOG_LEVELS,
                   help="log level for this run (default: CYLETTER_LOG_LEVEL, "
                        "then [preferences] log_level, then INFO)")
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init", help="create the encrypted profile archive")
    i.add_argument("--remember", action="store_true",
                   help="store the passphrase in the OS keyring")
    a = sub.add_parser("account", help="manage accounts")
    asub = a.add_subparsers(dest="sub", required=True)
    add = asub.add_parser("add")
    add.add_argument("name")
    add.add_argument("--host", help="IMAP server (default: from the OAuth provider)")
    add.add_argument("--user", required=True)
    add.add_argument("--port", type=int)
    add.add_argument("--security", choices=("tls", "starttls", "none"),
                     default="tls")
    add.add_argument("--allow-insecure", action="store_true",
                     help="permit security=none (clear text!)")
    add.add_argument("--email", default="", help="your address, needed to send")
    add.add_argument("--display-name", default="")
    add.add_argument("--smtp-host", default="")
    add.add_argument("--smtp-port", type=int, default=587)
    add.add_argument("--smtp-security", choices=("tls", "starttls", "none"),
                     default="starttls")
    add.add_argument("--smtp-user", default="")
    add.add_argument("--auth", choices=("password", "oauth2"), default="password")
    add.add_argument("--oauth-provider", choices=("google", "microsoft", "custom"))
    add.add_argument("--oauth-client-id", default="",
                     help="client id of your own registered application")
    add.add_argument("--oauth-auth-url", default="", help="custom provider only")
    add.add_argument("--oauth-token-url", default="", help="custom provider only")
    add.add_argument("--oauth-scope", default="", help="custom provider only")
    add.add_argument("--oauth-mechanism", choices=("XOAUTH2", "OAUTHBEARER"),
                     default="")
    asub.add_parser("list", help="list the accounts")
    ra = asub.add_parser("reauth", help="sign in again (OAuth2 accounts)")
    ra.add_argument("name")
    pa = asub.add_parser("password", help="store a new password for an "
                         "account, after trying it on the server")
    pa.add_argument("name")
    pa.add_argument("--no-check", action="store_true",
                    help="store it without trying it (no connection)")
    rm = asub.add_parser("remove", help="forget an account: its settings, its "
                         "stored password and the copy of its mail kept "
                         "here; the server is not touched")
    rm.add_argument("name")
    rm.add_argument("--force", action="store_true",
                    help="also when unsent mail of it is in the outbox")
    ed = asub.add_parser("edit", help="change settings of an account")
    ed.add_argument("name")
    ed.add_argument("--host", help="IMAP server")
    ed.add_argument("--user", dest="username", help="IMAP user name")
    ed.add_argument("--port", type=int)
    ed.add_argument("--security", choices=("tls", "starttls", "none"))
    ed.add_argument("--allow-insecure", action=argparse.BooleanOptionalAction,
                    help="permit security=none (clear text!)")
    ed.add_argument("--email", help="your address, needed to send")
    ed.add_argument("--display-name")
    ed.add_argument("--smtp-host")
    ed.add_argument("--smtp-port", type=int)
    ed.add_argument("--smtp-security", choices=("tls", "starttls", "none"))
    ed.add_argument("--smtp-user", dest="smtp_username")
    s = sub.add_parser("sync", help="send what is due, push changes, download mail")
    s.add_argument("accounts", nargs="*")
    s.add_argument("--quick", action="store_true",
                   help="only send, push the queued changes and refresh the "
                        "folders they touch plus INBOX")
    o = sub.add_parser("older", help="download older messages of a folder "
                       "(a first sync takes only the newest %d)" % WINDOW)
    o.add_argument("folder", help="folder id or path, e.g. INBOX")
    o.add_argument("-n", "--count", type=int, default=WINDOW,
                   help="how many (default %d)" % WINDOW)
    o.add_argument("--all", action="store_true", help="everything left")
    sub.add_parser("gui", help="open the graphical client (python-manatools)")
    sub.add_parser("folders", help="list folders with message counts")
    l = sub.add_parser("list", help="list messages in a folder")
    l.add_argument("folder", help="folder id or path, e.g. INBOX")
    sh = sub.add_parser("show", help="show a message")
    sh.add_argument("id", type=int)
    for verb, what in (
            ("read", "mark a message as read"),
            ("unread", "mark a message as unread"),
            ("flag", "flag a message"), ("unflag", "remove the flag of a message"),
            ("delete", "delete a message: to the Trash, or for good when it "
                       "is there already or the account has none")):
        v = sub.add_parser(verb, help="%s (queued for the server)" % what)
        v.add_argument("id", type=int)
    mv = sub.add_parser("move", help="move a message to another folder; into "
                        "a local archive it is removed from the server")
    mv.add_argument("id", type=int)
    mv.add_argument("folder")
    cp = sub.add_parser("copy", help="copy a message to another folder of its "
                        "account or to a local archive")
    cp.add_argument("id", type=int)
    cp.add_argument("folder", help="folder id or path, e.g. Keep/2026/Invoices")
    lo = sub.add_parser("local", help="local archives: folders kept only on "
                        "this computer")
    losub = lo.add_subparsers(dest="sub", required=True)
    losub.add_parser("list", help="list the local archives")
    lc = losub.add_parser("create", help="add an empty local archive")
    lc.add_argument("name", help="letters, digits, spaces and - _ .")
    lm = losub.add_parser("mkdir", help="add a folder, with missing parents")
    lm.add_argument("name", help="the local archive")
    lm.add_argument("path", help="e.g. 2026/Invoices")
    le = losub.add_parser("export", help="write a local archive to a new "
                          "archive file, encrypted with its own passphrase")
    le.add_argument("name", help="the local archive")
    le.add_argument("file", help="file to create, e.g. keep.cyletter")
    lr = losub.add_parser("rename", help="rename a local archive or, with "
                          "--folder, one of its folders")
    lr.add_argument("name", help="the local archive")
    lr.add_argument("new", help="the new name")
    lr.add_argument("--folder", metavar="PATH", help="rename this folder instead")
    ld = losub.add_parser("delete", help="delete a local archive or, with "
                          "--folder, one of its folders, with all the mail in it")
    ld.add_argument("name", help="the local archive")
    ld.add_argument("--folder", metavar="PATH", help="delete this folder instead")
    ld.add_argument("--yes", action="store_true",
                    help="really delete: this mail exists only here")
    ls = losub.add_parser("inspect", help="list what an archive file holds, "
                          "without importing it (read-only)")
    ls.add_argument("file")
    ls.add_argument("--list", metavar="FOLDER", dest="folder",
                    help="list the messages of this folder (id or path)")
    li = losub.add_parser("import", help="add the local archive(s) of an "
                          "exported archive file to this profile")
    li.add_argument("file")
    li.add_argument("--name", help="name to give it here (default: its own)")
    co = sub.add_parser("compose", help="queue a new message in the outbox")
    co.add_argument("--account")
    co.add_argument("--to", action="append")
    co.add_argument("--cc", action="append")
    co.add_argument("--bcc", action="append")
    co.add_argument("--subject", default="")
    co.add_argument("-m", "--message", help="body text; default reads stdin")
    co.add_argument("--attach", action="append", metavar="FILE")
    delay_help = ("hold the message SECONDS before it may be sent (0 = send at "
                  "the next sync); default from 'cyletter settings'")
    co.add_argument("--delay", type=int, metavar="SECONDS", help=delay_help)
    rp = sub.add_parser("reply", help="queue a reply to a stored message")
    rp.add_argument("id", type=int)
    rp.add_argument("--all", action="store_true", help="reply to all")
    rp.add_argument("--account")
    rp.add_argument("-m", "--message", help="text placed above the quote")
    rp.add_argument("--delay", type=int, metavar="SECONDS", help=delay_help)
    fw = sub.add_parser("forward", help="queue a forward of a stored message")
    fw.add_argument("id", type=int)
    fw.add_argument("--to", action="append", required=True)
    fw.add_argument("--account")
    fw.add_argument("-m", "--message")
    fw.add_argument("--delay", type=int, metavar="SECONDS", help=delay_help)
    ob = sub.add_parser("outbox",
                        help="list/retry/delete/send-now queued outgoing mail")
    ob.add_argument("action", nargs="?", choices=("retry", "delete", "send-now"))
    ob.add_argument("id", nargs="?", type=int)
    st = sub.add_parser("settings", help="show or change preferences")
    st.add_argument("--delay-send", action=argparse.BooleanOptionalAction,
                    help="hold every new message before sending it")
    st.add_argument("--send-delay", type=int, metavar="SECONDS",
                    help="how long a held message waits (default 60)")
    st.add_argument("--log-level", dest="pref_log_level", type=str.upper,
                    choices=LOG_LEVELS, help="level of the profile log (default INFO)")
    st.add_argument("--sync-after-change", choices=SYNC_AFTER_CHANGE,
                    help="what the window syncs after a change to a message: "
                         "the changed folders and the inbox, all folders, or "
                         "nothing until the next sync (default changed)")
    st.add_argument("--sync-every", type=int, metavar="MINUTES",
                    help="minutes between full syncs in the window, 0 for "
                         "never (default 10)")
    at = sub.add_parser("attachments", help="list or save a message's attachments")
    at.add_argument("id", type=int)
    at.add_argument("--save", type=int, metavar="N", help="save attachment number N")
    at.add_argument("-d", "--dir", help="directory to save into (default: .)")
    se = sub.add_parser("search", help="search stored mail")
    se.add_argument("text")
    return p


def _client_secret(prompt, provider):
    secret = os.environ.get("CYLETTER_OAUTH_CLIENT_SECRET")
    if secret is None and (provider is None or provider.client_secret_expected):
        secret = prompt("OAuth client secret (empty if none): ")
    return secret


def _account_from_args(args, prompt):
    """Build the AccountConfig plus the secrets it needs: (cfg, password, client_secret)."""
    kw = {}
    provider = None
    if args.auth == "oauth2":
        if not args.oauth_provider or not args.oauth_client_id:
            raise CliError("oauth2 needs --oauth-provider and --oauth-client-id")
        kw = dict(auth="oauth2", oauth_provider=args.oauth_provider,
                  oauth_client_id=args.oauth_client_id,
                  oauth_auth_url=args.oauth_auth_url,
                  oauth_token_url=args.oauth_token_url,
                  oauth_scope=args.oauth_scope,
                  oauth_mechanism=args.oauth_mechanism)
        if args.oauth_provider != "custom":
            from cyletter.core.oauth import get_provider
            provider = get_provider(args.oauth_provider)
    host = args.host or (provider.imap_host if provider else "")
    if not host:
        raise CliError("--host is required")
    smtp_host, smtp_port, smtp_security = args.smtp_host, args.smtp_port, args.smtp_security
    if provider and not smtp_host and args.email:
        smtp_host, smtp_port = provider.smtp_host, provider.smtp_port
        smtp_security = provider.smtp_security
    port = args.port or {"tls": 993, "starttls": 143, "none": 143}[args.security]
    cfg = AccountConfig(args.name, host, args.user, port, args.security,
                        args.allow_insecure, args.email, args.display_name,
                        smtp_host, smtp_port, smtp_security, args.smtp_user, **kw)
    if args.auth == "oauth2":
        cfg.validate()                          # before asking for anything
        return cfg, None, _client_secret(prompt, provider) or ""
    pw = os.environ.get("CYLETTER_IMAP_PASSWORD") or \
        prompt("IMAP password for %s: " % args.user)
    return cfg, pw, None


def main(argv=None, *, paths=None, secrets=None, prompt=getpass.getpass,
         out=print, opener=None):
    args = build_parser().parse_args(argv)
    paths = paths or Paths.default()
    level, problem = choose_level(args.log_level, paths.config_file)
    setup_logging(paths, level, console=args.verbose)
    if problem:
        log.warning("%s", problem)
    log.info("cyletter %s, Python %s, %s, command %s", cyletter.__version__,
             platform.python_version(), platform.platform(), args.cmd)
    try:
        app = App(paths, secrets or KeyringStore(), prompt, out, opener)
        if args.cmd == "init":
            app.init(args.remember)
        elif args.cmd == "account":
            if args.sub == "add":
                cfg, pw, secret = _account_from_args(args, prompt)
                app.account_add(cfg, pw, secret)
            elif args.sub == "reauth":
                app.account_reauth(args.name, _client_secret(prompt, None))
            elif args.sub == "password":
                app._account(args.name)             # before asking for anything
                pw = os.environ.get("CYLETTER_IMAP_PASSWORD") or \
                    app.prompt("New IMAP password for %s: " % args.name)
                app.account_password(args.name, pw, check=not args.no_check)
            elif args.sub == "remove":
                app.account_remove(args.name, args.force)
            elif args.sub == "edit":
                app.account_edit(args.name, **{k: getattr(args, k)
                                               for k in App.EDITABLE})
            else:
                app.account_list()
        elif args.cmd == "sync":
            run_async(app.sync(args.accounts, quick=args.quick))
        elif args.cmd == "older":
            if args.count < 1:
                raise CliError("--count must be at least 1")
            run_async(app.fetch_older(args.folder,
                                        None if args.all else args.count))
        elif args.cmd == "gui":
            from .gui import run_gui
            run_gui(app)
        elif args.cmd == "folders":
            app.folders()
        elif args.cmd == "list":
            app.list_messages(args.folder)
        elif args.cmd == "show":
            app.show(args.id)
        elif args.cmd == "search":
            app.search(args.text)
        elif args.cmd in ("read", "unread", "flag", "unflag", "delete"):
            app.act(args.cmd, args.id)
        elif args.cmd in ("move", "copy"):
            app.act(args.cmd, args.id, args.folder)
        elif args.cmd == "local":
            if args.sub == "create":
                app.local_create(args.name)
            elif args.sub == "mkdir":
                app.local_mkdir(args.name, args.path)
            elif args.sub == "export":
                app.local_export(args.name, args.file)
            elif args.sub == "import":
                app.local_import(args.file, args.name)
            elif args.sub == "rename":
                app.local_rename(args.name, args.new, args.folder)
            elif args.sub == "delete":
                app.local_delete(args.name, args.folder, args.yes)
            elif args.sub == "inspect":
                app.local_inspect(args.file, args.folder)
            else:
                app.local_list()
        elif args.cmd == "compose":
            body = args.message if args.message is not None else sys.stdin.read()
            app.compose(args.account, args.to, args.cc, args.bcc, args.subject,
                        body, args.attach, args.delay)
        elif args.cmd == "reply":
            app.reply(args.id, args.message, reply_all=args.all,
                      account=args.account, delay=args.delay)
        elif args.cmd == "forward":
            app.reply(args.id, args.message, forward_to=args.to,
                      account=args.account, delay=args.delay)
        elif args.cmd == "attachments":
            app.attachments(args.id, args.save, args.dir)
        elif args.cmd == "outbox":
            app.outbox(args.action, args.id)
        elif args.cmd == "settings":
            app.settings(args.delay_send, args.send_delay, args.pref_log_level,
                         args.sync_after_change, args.sync_every)
    except (CliError, OAuthError, ActionError, ComposeError, SmtpError, ConfigError, SecretError, ArchiveError, ImapError,
            ConnectionError, ssl.SSLError, OSError) as exc:
        log.error("%s: %s", type(exc).__name__, exc)
        print("cyletter: %s" % strip_controls(exc), file=sys.stderr)
        return 1
    except Exception:
        log.exception("internal error")
        where = log_file()
        print("cyletter: internal error, see %s" % (
            strip_controls(where) if where else "the messages above"), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
