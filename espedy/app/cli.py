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
from espedy.core.textsafe import strip_controls
from espedy.core.store import Archive, ArchiveError, WrongPassphrase
from espedy.core.mime import (ComposeError, Draft, build_message, make_forward,
                              make_reply, render_message)
from espedy.core.smtp import SmtpError, SmtpSender, send_outbox
from espedy.core.sync import ActionError, actions, sync_account

from .config import AccountConfig, ConfigError, Paths, load_accounts, save_accounts
from .secrets import KeyringStore, SecretError


class CliError(Exception):
    pass


class App:
    def __init__(self, paths, secrets, prompt=getpass.getpass, out=print):
        self.paths, self.secrets, self.prompt = paths, secrets, prompt
        # Everything printed may come from a hostile mail or server: no terminal
        # escape sequences or control characters get through.
        self.out = lambda text="": out(strip_controls(text))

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
        await self._send_one(arch, acc, acc_id)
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

    def _sender(self, acc):
        if not acc.can_send:
            raise CliError("account %s has no email/smtp_host configured" % acc.name)
        user = acc.smtp_username or acc.username
        password = self.secrets.get("smtp:" + acc.name) or \
            self.secrets.get("imap:" + acc.name)
        return SmtpSender(acc.smtp_host, acc.smtp_port, security=acc.smtp_security,
                          username=user, password=password,
                          ssl_context=self._ssl_context(acc),
                          allow_insecure=acc.allow_insecure)

    async def _send_one(self, arch, acc, acc_id):
        if not acc.can_send or not arch.outbox_items(acc_id, state="queued"):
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

    def queue_draft(self, arch, acc, draft):
        raw, env_from, rcpts = build_message(draft)
        acc_id = arch.find_account(acc.name)
        oid = arch.queue_outgoing(acc_id, env_from, rcpts, raw, draft.subject)
        self.out("queued as outbox #%d; 'espedy sync' sends it" % oid)
        return oid

    def compose(self, account, to, cc, bcc, subject, body, attach):
        acc = self._account_for_send(account)
        files = []
        for path in attach or []:
            with open(path, "rb") as fh:
                files.append((os.path.basename(path), fh.read(), None))
        draft = Draft(from_addr=acc.sender_address(), to=to or [], cc=cc or [],
                      bcc=bcc or [], subject=subject or "", body=body,
                      attachments=files)
        with self.open_archive() as arch:
            self.queue_draft(arch, acc, draft)

    def reply(self, message_id, body, reply_all=False, forward_to=None,
              account=None):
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
            self.queue_draft(arch, acc, draft)

    def outbox(self, action=None, outbox_id=None):
        with self.open_archive() as arch:
            if action in ("retry", "delete"):
                ids = {i["id"] for i in arch.outbox_items()}
                if outbox_id not in ids:
                    raise CliError("no such outbox entry: %s" % outbox_id)
                if action == "delete":
                    arch.outbox_delete(outbox_id)
                else:
                    arch.outbox_update(outbox_id, state="queued", error="")
            for i in arch.outbox_items():
                self.out("#%d  %-6s  %s  to %s%s" % (
                    i["id"], i["state"], i["subject"] or "(no subject)",
                    ", ".join(i["rcpts"]),
                    "   [%s]" % i["last_error"] if i["last_error"] else ""))

    def attachments(self, message_id, save=None, out_dir=None):
        from espedy.core.mime import is_risky, safe_name, save_to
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
    add.add_argument("--email", default="", help="your address, needed to send")
    add.add_argument("--display-name", default="")
    add.add_argument("--smtp-host", default="")
    add.add_argument("--smtp-port", type=int, default=587)
    add.add_argument("--smtp-security", choices=("tls", "starttls", "none"),
                     default="starttls")
    add.add_argument("--smtp-user", default="")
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
    co = sub.add_parser("compose", help="queue a new message in the outbox")
    co.add_argument("--account")
    co.add_argument("--to", action="append")
    co.add_argument("--cc", action="append")
    co.add_argument("--bcc", action="append")
    co.add_argument("--subject", default="")
    co.add_argument("-m", "--message", help="body text; default reads stdin")
    co.add_argument("--attach", action="append", metavar="FILE")
    rp = sub.add_parser("reply", help="queue a reply to a stored message")
    rp.add_argument("id", type=int)
    rp.add_argument("--all", action="store_true", help="reply to all")
    rp.add_argument("--account")
    rp.add_argument("-m", "--message", help="text placed above the quote")
    fw = sub.add_parser("forward", help="queue a forward of a stored message")
    fw.add_argument("id", type=int)
    fw.add_argument("--to", action="append", required=True)
    fw.add_argument("--account")
    fw.add_argument("-m", "--message")
    ob = sub.add_parser("outbox", help="list/retry/delete queued outgoing mail")
    ob.add_argument("action", nargs="?", choices=("retry", "delete"))
    ob.add_argument("id", nargs="?", type=int)
    at = sub.add_parser("attachments", help="list or save a message's attachments")
    at.add_argument("id", type=int)
    at.add_argument("--save", type=int, metavar="N", help="save attachment number N")
    at.add_argument("-d", "--dir", help="directory to save into (default: .)")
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
                    args.allow_insecure, args.email, args.display_name,
                    args.smtp_host, args.smtp_port, args.smtp_security,
                    args.smtp_user), pw)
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
        elif args.cmd == "compose":
            body = args.message if args.message is not None else sys.stdin.read()
            app.compose(args.account, args.to, args.cc, args.bcc, args.subject,
                        body, args.attach)
        elif args.cmd == "reply":
            app.reply(args.id, args.message, reply_all=args.all,
                      account=args.account)
        elif args.cmd == "forward":
            app.reply(args.id, args.message, forward_to=args.to,
                      account=args.account)
        elif args.cmd == "attachments":
            app.attachments(args.id, args.save, args.dir)
        elif args.cmd == "outbox":
            app.outbox(args.action, args.id)
    except (CliError, ActionError, ComposeError, SmtpError, ConfigError, SecretError, ArchiveError, ImapError,
            ConnectionError, ssl.SSLError, OSError) as exc:
        print("espedy: %s" % strip_controls(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
