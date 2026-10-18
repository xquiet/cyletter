# SPDX-License-Identifier: GPL-3.0-or-later
"""Run a throwaway Dovecot 2.4 as the current user on localhost (no root).

The instance lives in a mkdtemp directory under /tmp (short path: Dovecot's
unix sockets need it) and is removed on stop().
"""

import grp
import imaplib
import os
import pwd
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

CONFIG = """\
dovecot_config_version = 2.4.5
dovecot_storage_version = 2.4.5
base_dir = {root}/run
state_dir = {root}/state
log_path = {root}/dovecot.log
listen = 127.0.0.1
protocols {{
  imap = yes
}}
default_internal_user = {user}
default_internal_group = {group}
default_login_user = {user}
first_valid_uid = {uid}
mail_driver = maildir
mail_path = {root}/mail/%{{user}}
mail_home = {root}/home/%{{user}}
ssl = required
ssl_server_cert_file = {root}/cert.pem
ssl_server_key_file = {root}/key.pem
auth_allow_cleartext = no
passdb passwd-file {{
  passwd_file_path = {root}/users
}}
userdb static {{
  fields {{
    uid = {uid}
    gid = {gid}
  }}
}}
namespace inbox {{
  inbox = yes
  separator = /
  mailbox Sent {{
    special_use = \\Sent
    auto = create
  }}
  mailbox Trash {{
    special_use = \\Trash
    auto = create
  }}
}}
service imap-login {{
  chroot =
  inet_listener imap {{
    port = {imap_port}
  }}
  inet_listener imaps {{
    port = {imaps_port}
    ssl = yes
  }}
}}
"""


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def available():
    return shutil.which("dovecot") is not None and shutil.which("openssl") is not None


class Dovecot:
    USER, PASSWORD = "ada", "secret"

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="dv-", dir="/tmp"))
        self.imap_port, self.imaps_port = _free_port(), _free_port()
        self.proc = None
        self.cafile = self.root / "cert.pem"

    # -- lifecycle ---------------------------------------------------------

    def start(self):
        r = self.root
        for sub in ("run", "state", "mail", "home"):
            (r / sub).mkdir()
        (r / "users").write_text("%s:{PLAIN}%s\n" % (self.USER, self.PASSWORD))
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
             "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", str(r / "key.pem"),
             "-out", str(self.cafile), "-days", "1", "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1"],
            check=True, capture_output=True)
        uid, gid = os.getuid(), os.getgid()
        (r / "dovecot.conf").write_text(CONFIG.format(
            root=r, user=pwd.getpwuid(uid).pw_name, group=grp.getgrgid(gid).gr_name,
            uid=uid, gid=gid, imap_port=self.imap_port, imaps_port=self.imaps_port))
        self.proc = subprocess.Popen(
            ["dovecot", "-F", "-c", str(r / "dovecot.conf")],
            stdout=open(r / "stdout.log", "wb"), stderr=subprocess.STDOUT)
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("dovecot exited early:\n" + self.log())
            try:
                with socket.create_connection(("127.0.0.1", self.imaps_port), 0.5):
                    time.sleep(0.3)
                    return self
            except OSError:
                time.sleep(0.2)
        raise RuntimeError("dovecot did not start:\n" + self.log())

    def stop(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
            self.proc = None
        # root came from mkdtemp(prefix="dv-", dir="/tmp"); refuse anything else
        if self.root.parent == Path("/tmp") and self.root.name.startswith("dv-"):
            shutil.rmtree(self.root, ignore_errors=True)

    def log(self):
        out = []
        for name in ("stdout.log", "dovecot.log"):
            p = self.root / name
            if p.exists():
                out.append(p.read_text(errors="replace")[-3000:])
        return "\n".join(out)

    # -- independent access (stdlib imaplib, not our client) ----------------

    def raw(self):
        ctx = ssl.create_default_context(cafile=str(self.cafile))
        c = imaplib.IMAP4_SSL("127.0.0.1", self.imaps_port, ssl_context=ctx)
        c.login(self.USER, self.PASSWORD)
        return c
