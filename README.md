# <img src="cyletter/app/icons/cyletter.svg" width="48" align="top"> cyletter

A classic mail client: simple, working, to read and write mail, security oriented.
IMAP and SMTP over TLS, an encrypted local archive, no groupware suite and no
browser engine in the core.

Target: Linux first. Python + python-manatools. Core library separate
from GUI.

Status: early development. Working: encrypted archive, IMAP sync (QRESYNC/CONDSTORE),
offline changes, SMTP outbox, compose/reply/forward, attachments, HTML reading pane.

![cyletter main window](docs/screenshots/main-newsletter.png)

- [Specification](docs/SPEC.md)
- [Local archive design](docs/ARCHIVE.md)
- [Stack evaluation](docs/STACK-EVALUATION.md)

OAuth2 (Gmail, Microsoft 365): register your own client id, then
`python -m cyletter account add me --user me@gmail.com --email me@gmail.com --auth oauth2 --oauth-provider google --oauth-client-id ID`
(opens the browser; `cyletter account reauth me` signs in again). See `docs/SECURITY_AND_PERFORMANCE.md`.

Copyright © 2026 Matteo Pasotti <xquiet@coriolite.com>

Licence: GPL-3.0-or-later (see `LICENSE`).

## AI disclosure

cyletter is developed with AI assistance. A portion of the code, tests and
documentation was written with Anthropic's Claude, working through Claude
Code under the maintainer's direction.

The maintainer sets the design (see [`docs/SPEC.md`](docs/SPEC.md)), reviews
every change before it is committed, and is responsible for what ships.

Contributions written with AI tools are welcome under the same rules as any
other: you must understand the change and have tested it.

## Try it (development)

```
python -m cyletter init
python -m cyletter account add home --host imap.example.org --user me
python -m cyletter sync
python -m cyletter gui      # needs python-manatools with YHtmlView (current main)
```

In the GUI, File > Add account... (shown automatically when none exists) fills the
servers from the address, tests the connection and signs in with a password or OAuth2.

GUI backend follows `MUI_BACKEND` (`qt`, `gtk`, `ncurses`, `web`).
Put a python-manatools checkout that has `YHtmlView` on `PYTHONPATH`.

Try the window without an account: `CYLETTER_HOME=/tmp/cyletter-demo CYLETTER_PASSPHRASE=demo
python3 tools/make_demo_profile.py`, then run `gui` with the same variables.
