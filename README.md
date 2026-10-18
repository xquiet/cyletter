# espedy

A classic mail client: simple, working, to read and write mail, security oriented.
IMAP and SMTP over TLS, an encrypted local archive, no groupware suite and no
browser engine in the core.

Target: Mageia Linux first. Python + python-manatools. Core library separate
from GUI.

Status: early development. Working: encrypted archive, IMAP sync (QRESYNC/CONDSTORE),
offline changes, SMTP outbox, compose/reply/forward, attachments, HTML reading pane.

![espedy main window](docs/screenshots/main-newsletter.png)

- [Specification](docs/SPEC.md)
- [Local archive design](docs/ARCHIVE.md)
- [Stack evaluation](docs/STACK-EVALUATION.md)

Licence: GPL-3.0-or-later (see `LICENSE`).

## Try it (development)

```
python -m espedy init
python -m espedy account add home --host imap.example.org --user me
python -m espedy sync
python -m espedy gui      # needs python-manatools with YHtmlView (htmlview branch)
```

GUI backend follows `MUI_BACKEND` (`qt`, `gtk`, `ncurses`, `web`).
Put a python-manatools checkout that has `YHtmlView` on `PYTHONPATH`.

Try the window without an account: `ESPEDY_HOME=/tmp/espedy-demo ESPEDY_PASSPHRASE=demo
python3 tools/make_demo_profile.py`, then run `gui` with the same variables.
