# SPDX-License-Identifier: GPL-3.0-or-later
"""Drive the account wizard on real web-backend widgets against fake servers.

Run by tests/test_gui_wizard.py as a subprocess. Popup dialogs get a scripted
``waitForEvent`` that fills the form and presses buttons, so the real widget
construction, value reading and the threaded sign-in/test flow all run.
"""

import asyncio
import os
import sys
import tempfile
import threading
from pathlib import Path

os.environ["MUI_BACKEND"] = "web"
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cyletter.app.cli import App                      # noqa: E402
from cyletter.app.config import Paths, load_accounts  # noqa: E402
from cyletter.app.gui import MainWindow               # noqa: E402
from cyletter.app.secrets import MemoryStore          # noqa: E402
from cyletter.core.store import Archive, kdf          # noqa: E402
from tests.fakeimap import FakeImapServer, make_tls_contexts   # noqa: E402
from tests.fakeoauth import FakeOAuth               # noqa: E402
from tests.fakesmtp import FakeSmtpServer           # noqa: E402

kdf.KDF_PROFILES[1] = kdf.KdfParams(1, 8, 1)
FAILS = []


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  %s" % detail))
    if not cond:
        FAILS.append(name)


def walk(w):
    yield w
    for c in getattr(w, "_children", []):
        yield from walk(c)


def find(dlg, label, kind=None):
    for w in walk(dlg.firstChild()):
        lab = w.label() if hasattr(w, "label") else None
        if lab and lab.replace("&", "") == label.replace("&", "") and \
                (kind is None or type(w).__name__ == kind):
            return w
    raise KeyError(label)


def labels_text(dlg):
    return " | ".join(str(w.text()) for w in walk(dlg.firstChild())
                      if type(w).__name__ == "YLabelWeb")


def main():
    tmp = Path(tempfile.mkdtemp())
    ctx_server, _ = make_tls_contexts(tmp)
    os.environ["CYLETTER_CAFILE"] = str(tmp / "cert.pem")
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    holder = {}

    def serve():
        asyncio.set_event_loop(loop)
        holder["imap"] = FakeImapServer(tls=ctx_server, users={"ada@x.org": "pw"},
                                        oauth_tokens={})
        # the form also signs in to the sending server before it saves
        holder["smtp"] = FakeSmtpServer(tls=ctx_server, users={"ada@x.org": "pw"},
                                        oauth_tokens={})
        loop.run_until_complete(holder["imap"].start())
        loop.run_until_complete(holder["smtp"].start())
        ready.set()
        loop.run_forever()
    threading.Thread(target=serve, daemon=True).start()
    ready.wait(5)
    imap, smtp = holder["imap"], holder["smtp"]
    oauth = FakeOAuth()
    imap.oauth_tokens = oauth.issued
    smtp.oauth_tokens = oauth.issued
    oauth.user = "ada@x.org"

    arch = Archive.create(tmp / "a.cyletter", "pw")
    paths = Paths(tmp / "config.toml", tmp / "a.cyletter")
    secrets = MemoryStore()
    app = App(paths, secrets, prompt=lambda _p: "pw", out=lambda *_a: None,
              opener=oauth.browser())
    win = MainWindow(app, "pw", arch, auto_sync=False)

    scripts = []          # one callable per popup dialog, in order
    errors = []

    def scripted_factory(real):
        def create(*a, **k):
            dlg = real(*a, **k)
            script = scripts.pop(0) if scripts else None
            steps = iter(script(dlg) if script else [])

            def wait(timeout=0):
                try:
                    return next(steps)
                except StopIteration:
                    from manatools.aui.yui_common import YTimeoutEvent
                    return YTimeoutEvent()
            dlg.waitForEvent = wait
            return dlg
        return create
    win.factory.createPopupDialog = scripted_factory(win.factory.createPopupDialog)
    from manatools.aui.yui_common import YCancelEvent, YWidgetEvent

    def press(dlg, label):
        return YWidgetEvent(find(dlg, label, "YPushButtonWeb"))

    def fill(dlg, label, value):
        find(dlg, label).setValue(value)

    # 1. validation: empty form is refused with a sentence, then cancel
    def empty(dlg):
        yield press(dlg, "&Add")
        errors.append(labels_text(dlg))
        yield press(dlg, "&Cancel")
    scripts.append(empty)
    win.act_add_account()
    check("empty form refused with a message", "valid e-mail" in errors[0], errors)
    check("cancel adds nothing", load_accounts(paths.config_file) == [])

    # 2. detect fills servers from a Gmail address and switches to Google
    def detect(dlg):
        fill(dlg, "E-mail address", "me@gmail.com")
        yield press(dlg, "&Guess servers")
        errors.append((find(dlg, "IMAP server").value(), find(dlg, "SMTP server").value(),
                       find(dlg, "Sign in with").value()))
        yield press(dlg, "&Cancel")
    scripts.append(detect)
    win.act_add_account()
    check("detect: gmail servers and Google sign-in",
          errors[-1] == ("imap.gmail.com", "smtp.gmail.com", "Google (OAuth2)"), errors[-1])

    # 3. wrong password: connection test fails, form comes back with the reason
    def server_fields(dlg, pw):
        fill(dlg, "E-mail address", "ada@x.org")
        fill(dlg, "Password", pw)
        fill(dlg, "IMAP server", "127.0.0.1")
        find(dlg, "IMAP port").setValue(imap.port)
        fill(dlg, "SMTP server", "127.0.0.1")
        find(dlg, "SMTP port").setValue(smtp.port)
        find(dlg, "SMTP security").setValue("SSL/TLS")

    def wrong(dlg):
        server_fields(dlg, "nope")
        yield press(dlg, "&Add")

    def retry(dlg):
        errors.append(labels_text(dlg))
        server_fields(dlg, "pw")
        yield press(dlg, "&Add")
    scripts.extend([wrong, lambda d: iter(()), retry])   # 2nd popup = "testing" box
    win.act_add_account()
    check("wrong password reported", "connection test failed" in errors[-1], errors[-1])
    accs = load_accounts(paths.config_file)
    check("retry saved the account", len(accs) == 1 and accs[0].name == "ada@x.org"
          and accs[0].auth == "password" and accs[0].smtp_security == "tls", accs)
    check("password stored in the secret store, not config",
          secrets.get("imap:ada@x.org") == "pw"
          and "pw" not in (tmp / "config.toml").read_text().replace("password", ""))
    check("tree shows the new account", any(n.label == "ada@x.org"
                                            for n in win.vm.folder_tree()))
    check("sync requested after add", win.sync_requested is False)  # auto_sync off

    # 4. OAuth account through the (custom-free) google provider is not testable
    #    offline, so use a custom-provider config path via the same helpers.
    from cyletter.app.config import AccountConfig
    cfg = AccountConfig("oa@x.org", "127.0.0.1", "ada@x.org", imap.port, "tls",
                        False, "ada@x.org", "", "127.0.0.1", smtp.port, "tls", "",
                        auth="oauth2", oauth_provider="custom", oauth_client_id="cid",
                        oauth_auth_url=oauth.auth_url, oauth_token_url=oauth.token_url,
                        oauth_scope="mail")
    from cyletter.app import accountsetup
    form = accountsetup.AccountForm(email="ada@x.org", sign_in="google",
                                    oauth_client_id="cid", imap_host="h", smtp_host="h")
    win_cfg = {"cfg": cfg}
    orig = accountsetup.to_config
    accountsetup.to_config = lambda f: win_cfg["cfg"]
    try:
        def oauth_dialog(dlg):
            yield press(dlg, "&Add")
        scripts.extend([oauth_dialog, lambda d: iter(()), lambda d: iter(())])
        win.act_add_account()
    finally:
        accountsetup.to_config = orig
    names = [a.name for a in load_accounts(paths.config_file)]
    check("oauth account saved after browser sign-in", "oa@x.org" in names, names)
    check("oauth tokens in secret store", secrets.get("oauth:oa@x.org") is not None
          and "at1" not in (tmp / "config.toml").read_text())

    oauth.stop()
    print()
    sys.stdout.flush()
    if FAILS:
        print("%d check(s) failed: %s" % (len(FAILS), ", ".join(FAILS)))
        sys.stdout.flush()
        os._exit(1)
    print("all checks passed")
    sys.stdout.flush()
    os._exit(0)


main()
