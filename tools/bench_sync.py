#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Benchmark IMAP sync against a throwaway real Dovecot (needs dovecot installed).

    python3 tools/bench_sync.py [messages] [--keep-archive PATH]

Seeds the Maildir directly (fast), then times: first sync, no-change resync,
resync after 200 flag changes + 200 new messages, list view and search.
"""

import asyncio
import os
import random
import resource
import ssl
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))

from cyletter.app.viewmodel import MailViewModel  # noqa: E402
from cyletter.core.imap import ImapClient  # noqa: E402
from cyletter.core.store import Archive, kdf  # noqa: E402
from cyletter.core.sync import sync_account  # noqa: E402
import dovecot_harness  # noqa: E402

WORDS = ("alpha beta gamma delta orbit engine compiler schedule release merge window "
         "kernel patch review notes draft attached budget invoice meeting lunch").split()


def make_message(n, rnd):
    body_words = rnd.randint(40, 600)
    body = " ".join(rnd.choice(WORDS) for _ in range(body_words))
    lines = [body[i:i + 72] for i in range(0, len(body), 72)]
    return ("From: Sender %d <s%d@example.org>\r\nTo: me@example.org\r\n"
            "Subject: Bench message %d %s\r\nDate: Sat, 17 Oct 2026 10:%02d:%02d +0000\r\n"
            "Message-ID: <bench%d@example.org>\r\nMIME-Version: 1.0\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n"
            % (n % 500, n % 500, n, rnd.choice(WORDS), (n // 60) % 60, n % 60, n,
               "\r\n".join(lines))).encode()


def seed(dv, count, start=0):
    rnd = random.Random(1234 + start)
    cur = dv.root / "mail" / dv.USER / "cur"
    cur.mkdir(parents=True, exist_ok=True)
    for dirname in ("new", "tmp"):
        (cur.parent / dirname).mkdir(exist_ok=True)
    total = 0
    for i in range(start, start + count):
        raw = make_message(i, rnd)
        total += len(raw)
        (cur / ("%d.M%dP1.bench:2,S" % (1700000000 + i, i))).write_bytes(raw)
    return total


def rss_mb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


async def main(count, keep):
    kdf.KDF_PROFILES[1] = kdf.KdfParams(1, 8, 1)
    dv = dovecot_harness.Dovecot().start()
    ctx = ssl.create_default_context(cafile=str(dv.cafile))
    path = Path(keep) if keep else dv.root / "bench.cyletter"
    try:
        t = time.time()
        size = seed(dv, count)
        print("seeded %d messages, %.0f MB, %.1fs" % (count, size / 1e6, time.time() - t))
        arch = Archive.create(path, "pw")
        acc = arch.add_account("bench", "imap")

        async def connect():
            c = ImapClient("127.0.0.1", dv.imaps_port, ssl_context=ctx, timeout=120)
            await c.connect()
            await c.login(dv.USER, dv.PASSWORD)
            return c

        def phase(name, t0, extra=""):
            print("%-34s %7.2fs   rss %5.0f MB  %s" % (name, time.time() - t0, rss_mb(), extra))

        c = await connect()
        t = time.time()
        rep = await sync_account(arch, acc, c, only={"INBOX"}, window=None)
        phase("first sync", t, "added %d" % rep["INBOX"].added)
        await c.close()
        print("archive size %.0f MB (%.1f%% of raw)" % (
            path.stat().st_size / 1e6, 100.0 * path.stat().st_size / size))

        c = await connect()
        t = time.time()
        rep = await sync_account(arch, acc, c, only={"INBOX"}, window=None)
        phase("resync, nothing changed", t, "added %d" % rep["INBOX"].added)

        raw = dv.raw()
        raw.select("INBOX")
        t = time.time()
        raw.uid("STORE", "1:200", "+FLAGS", "(\\Flagged)")
        seed(dv, 200, start=count)
        raw.noop()
        raw.logout()
        t = time.time()
        rep = await sync_account(arch, acc, c, only={"INBOX"}, window=None)
        phase("resync, 200 flags + 200 new", t,
              "added %d, flags %d" % (rep["INBOX"].added, rep["INBOX"].flags_changed))
        await c.close()

        vm = MailViewModel(arch)
        fid = arch.folder_by_remote(acc, "INBOX")
        t = time.time()
        rows, trunc = vm.messages(fid)
        phase("list view rows (newest %d)" % len(rows), t)
        t = time.time()
        hits = arch.search("compiler")
        phase("search 'compiler'", t, "%d hits" % len(hits))
        t = time.time()
        vm.folder_tree()
        phase("folder tree with counts", t)
        t = time.time()
        arch.close()
        t = time.time()
        a2 = Archive.open(path, "pw")
        phase("reopen archive", t)
        a2.close()
    finally:
        dv.stop()


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    keep = sys.argv[sys.argv.index("--keep-archive") + 1] if "--keep-archive" in sys.argv else None
    if keep in args:
        args.remove(keep)
    asyncio.run(main(int(args[0]) if args else 20000, keep))
