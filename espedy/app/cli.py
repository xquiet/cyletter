# SPDX-License-Identifier: GPL-3.0-or-later
"""Headless command-line front end: init, account, sync, folders, list, show, search."""

import argparse
import asyncio
import getpass
import os
import ssl
import sys
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser

from espedy.core.imap import ImapClient, ImapError
from espedy.core.store import Archive, ArchiveError, WrongPassphrase
from espedy.core.sync import ActionError, actions, sync_account

from .config import AccountConfig, ConfigError, Paths, load_accounts, save_accounts
from .secrets import KeyringStore, SecretError


class CliError(Exception):
    pass


class App:
    def __init__(self, paths, secrets, prompt=getpass.getpass, out=print):
        self.paths, self.secrets, self.prompt, self.out = paths, secrets, prompt, out

    def passphrase(self, confirm=False):
        pw = os.environ.get("ESPEDY_PASSPHRASE")
        if pw is None:
            pw = self.secrets.get("archive")
        if pw is None:
            pw = self.prompt("Archive passphrase: ")
            if confirm and self.prompt("Repeat passphrase: ") != pw:
                raise CliError("passphrases differ")
        if not pw:
            raise CliError("empty passphrase refused")
        return pw

    def open_archive(self):
        if not self.paths.archive.exists():
            raise CliError("no archive; run 'espedy init' first")
        try:
            return Archive.open(self.paths.archive, self.passphrase())
        except WrongPassphrase:
            raise CliError("wrong passphrase") from None

    # -- commands ----------------------------------------------------------

    def init(self, remember=False):
        if self.paths.archive.exists():
            raise CliError("archive already exists: %s" % self.paths.archive)
        pw = self.passphrase(confirm=True)
        self.paths.archive.parent.mkdir(parents=True, exist_ok=True)
        Archive.create(self.paths.archive, pw, name="profile").close()
        os.chmod(self.paths.archive, 0o600)
        if remember:
            self.secrets.set("archive", pw)
        self.out("created %s" % self.paths.archive)

    def account_add(self, cfg: AccountConfig, password):
        cfg.validate()
        accounts = load_accounts(self.paths.config_file)
        if any(a.name == cfg.name for a in accounts):
            raise CliError("account exists: %s" % cfg.name)
        with self.open_archive() as arch:
            arch.add_account(cfg.name, "imap")
        self.secrets.set("imap:" + cfg.name, password)
        save_accounts(self.paths.config_file, accounts + [cfg])
        self.out("added account %s" % cfg.name)

    def account_list(self):
        for a in load_accounts(self.paths.config_file):
            self.out("%s  %s@%s:%d  %s" % (a.name, a.username, a.host, a.port,
                                           a.security))

    async def sync(self, names=None):
        accounts = load_accounts(self.paths.config_file)
        if names:
            missing = set(names) - {a.name for a in accounts}
            if missing:
                raise CliError("unknown account: %s" % ", ".join(sorted(missing)))
            accounts = [a for a in accounts if a.name in names]
        if not accounts:
            raise CliError("no accounts configured")
        with self.open_archive() as arch:
            for acc in accounts:
                await self._sync_one(arch, acc)

    async def _sync_one(self, arch, acc):
        password = self.secrets.get("imap:" + acc.name)
        if password is None:
            raise CliError("no stored password for %s" % acc.name)
        acc_id = arch.find_account(acc.name)
        if acc_id is None:
            acc_id = arch.add_account(acc.name, "imap")
        client = ImapClient(acc.host, acc.port, security=acc.security,
                            allow_insecure=acc.allow_insecure,
                            ssl_context=self._ssl_context(acc))
        self.out("[%s] connecting to %s:%d (%s)" % (acc.name, acc.host, acc.port,
                                                    acc.security))
        await client.connect()
        try:
            await client.login(acc.username, password)
            results = await sync_account(arch, acc_id, client)
        finally:
            await client.logout()
        if results.push is not None and (results.push.done or results.push.dropped):
            self.out("  pushed %d change(s)" % results.push.done)
            for kind, reason in results.push.dropped:
                self.out("  dropped %s change: %s" % (kind, reason))
        for name, r in sorted(results.items()):
            self.out("  %-30s +%d -%d ~%d%s" % (
                name, r.added, r.removed, r.flags_changed,
                "  (reset)" if r.reset else ""))

    def _ssl_context(self, acc):
        cafile = os.environ.get("ESPEDY_CAFILE")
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
        raise CliError("no such folder: %s" % ref)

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
                actions.move_message(arch, message_id,
                                     self._resolve_folder(arch, folder))
            n = len(arch.pending_ops())
            if n:
                self.out("%d change(s) waiting for 'espedy sync'" % n)

    def search(self, text):
        with self.open_archive() as arch:
            for mid in arch.search(text):
                row = arch.message_row(mid)
                self.out("%6d  %-25.25s  %s" % (mid, row[5], row[4]))


def build_parser():
    p = argparse.ArgumentParser(prog="espedy",
                                description="espedy mail client (headless CLI)")
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init", help="create the encrypted profile archive")
    i.add_argument("--remember", action="store_true",
                   help="store the passphrase in the OS keyring")
    a = sub.add_parser("account", help="manage accounts")
    asub = a.add_subparsers(dest="sub", required=True)
    add = asub.add_parser("add")
    add.add_argument("name")
    add.add_argument("--host", required=True)
    add.add_argument("--user", required=True)
    add.add_argument("--port", type=int)
    add.add_argument("--security", choices=("tls", "starttls", "none"),
                     default="tls")
    add.add_argument("--allow-insecure", action="store_true",
                     help="permit security=none (clear text!)")
    asub.add_parser("list")
    s = sub.add_parser("sync", help="download mail")
    s.add_argument("accounts", nargs="*")
    sub.add_parser("gui", help="open the graphical client (python-manatools)")
    sub.add_parser("folders", help="list folders with message counts")
    l = sub.add_parser("list", help="list messages in a folder")
    l.add_argument("folder", help="folder id or path, e.g. INBOX")
    sh = sub.add_parser("show", help="show a message")
    sh.add_argument("id", type=int)
    for verb in ("read", "unread", "flag", "unflag", "delete"):
        v = sub.add_parser(verb, help="%s a message (queued for the server)" % verb)
        v.add_argument("id", type=int)
    mv = sub.add_parser("move", help="move a message to another folder")
    mv.add_argument("id", type=int)
    mv.add_argument("folder")
    se = sub.add_parser("search", help="search stored mail")
    se.add_argument("text")
    return p


def main(argv=None, *, paths=None, secrets=None, prompt=getpass.getpass,
         out=print):
    args = build_parser().parse_args(argv)
    try:
        app = App(paths or Paths.default(), secrets or KeyringStore(), prompt, out)
        if args.cmd == "init":
            app.init(args.remember)
        elif args.cmd == "account":
            if args.sub == "add":
                port = args.port or {"tls": 993, "starttls": 143,
                                     "none": 143}[args.security]
                pw = os.environ.get("ESPEDY_IMAP_PASSWORD") or \
                    prompt("IMAP password for %s: " % args.user)
                app.account_add(AccountConfig(
                    args.name, args.host, args.user, port, args.security,
                    args.allow_insecure), pw)
            else:
                app.account_list()
        elif args.cmd == "sync":
            asyncio.run(app.sync(args.accounts))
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
        elif args.cmd == "move":
            app.act("move", args.id, args.folder)
    except (CliError, ActionError, ConfigError, SecretError, ArchiveError, ImapError,
            ConnectionError, ssl.SSLError, OSError) as exc:
        print("espedy: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
