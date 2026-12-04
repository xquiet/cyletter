# SPDX-License-Identifier: GPL-3.0-or-later
"""Ask the archive passphrase in the web page, before the main window exists.

Run by tests/test_gui_web.py as a subprocess (the web server needs a clean
process). Exit 0 = pass. Needs a python-manatools with YHtmlView and the
process-wide web server on sys.path.

A browser is played by a bare WebSocket client: the prompt must arrive as a
modal, a wrong passphrase must bring it back with an error, and the right one
must reach the main window, all without the page being told to shut down.
"""

import base64
import json
import os
import re
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

os.environ["MUI_BACKEND"] = "web"
os.environ.pop("CYLETTER_PASSPHRASE", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cyletter.app import gui                          # noqa: E402
from cyletter.app.cli import App                      # noqa: E402
from cyletter.app.config import Paths                 # noqa: E402
from cyletter.app.secrets import MemoryStore          # noqa: E402
from cyletter.core.store import Archive, kdf          # noqa: E402

kdf.KDF_PROFILES[1] = kdf.KdfParams(1, 8, 1)
FAILS = []


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  %s" % detail))
    if not cond:
        FAILS.append(name)


class Browser:
    """Just enough of a WebSocket client to see what the page is sent."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\nOrigin: http://127.0.0.1:%d\r\n\r\n"
            % (port, key, port)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            head += self.sock.recv(1)
        assert b" 101 " in head.split(b"\r\n")[0], head
        self.seen = []

    def send(self, obj):
        data, mask = json.dumps(obj).encode(), os.urandom(4)
        assert len(data) < 126
        self.sock.sendall(bytes([0x81, 0x80 | len(data)]) + mask
                          + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _exact(self, n):
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        return data

    def recv(self):
        b0, b1 = self._exact(2)
        n = b1 & 0x7F
        if n == 126:
            n = struct.unpack(">H", self._exact(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", self._exact(8))[0]
        data = self._exact(n)
        if b0 & 0x0F == 8:
            raise EOFError
        if b0 & 0x0F != 1:
            return self.recv()
        msg = json.loads(data)
        self.seen.append(msg["type"])
        return msg

    def wait_for(self, kind):
        while True:
            msg = self.recv()
            if msg["type"] == kind:
                return msg


def prompt_ids(html):
    """The password field and the OK button of a show_modal fragment."""
    def wid(tag):
        return (re.search(r'data-widget-id="([^"]+)"', tag)
                or re.search(r'id="([^"]+)"', tag)).group(1)
    field = wid(re.search(r'<input[^>]*type="password"[^>]*>', html).group(0))
    for m in re.finditer(r"<button[^>]*>(.*?)</button>", html, re.S):
        if re.sub(r"<[^>]+>|&amp;|&", "", m.group(1)).strip() == "OK":
            return field, wid(m.group(0))
    raise AssertionError("no OK button in the prompt")


def answer(browser, html, passphrase):
    field, ok = prompt_ids(html)
    browser.send({"type": "event", "widget_id": field, "reason": "ValueChanged",
                  "data": {"value": passphrase}})
    browser.send({"type": "event", "widget_id": ok, "reason": "Activated", "data": {}})


class FakeMainWindow:
    opened = threading.Event()
    passphrase = None

    def __init__(self, app, passphrase, archive):
        FakeMainWindow.passphrase = passphrase

    def run(self):
        FakeMainWindow.opened.set()


def main():
    tmp = Path(tempfile.mkdtemp())
    Archive.create(tmp / "a.cyletter", "right").close()
    app = App(Paths(tmp / "c.toml", tmp / "a.cyletter"), MemoryStore(),
              prompt=lambda _p: "terminal", out=lambda *_a: None)
    gui.MainWindow = FakeMainWindow
    threading.Thread(target=gui.run_gui, args=(app,), daemon=True).start()

    from manatools.aui.backends.web import server as webserver
    if not hasattr(webserver, "current_server"):
        check("manatools has the process-wide web server", False,
              "use the htmlview branch with main merged")
        return 1
    for _ in range(100):
        srv = webserver.current_server()
        if srv is not None and srv.port:
            break
        time.sleep(0.05)
    browser = Browser(srv.port)
    browser.send({"type": "ready"})

    modal = browser.wait_for("show_modal")
    check("prompt is a modal in the page", "Archive passphrase" in modal["html"])
    answer(browser, modal["html"], "wrong")
    modal = browser.wait_for("show_modal")
    check("wrong passphrase: prompt again with the error",
          "Wrong passphrase" in modal["html"])
    answer(browser, modal["html"], "right")
    check("right passphrase: main window", FakeMainWindow.opened.wait(10))
    check("main window got the passphrase", FakeMainWindow.passphrase == "right")
    check("page never told to shut down", "shutdown" not in browser.seen,
          browser.seen)
    print("FAILED: %s" % ", ".join(FAILS) if FAILS else "all checks passed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
