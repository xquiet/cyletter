# espedy

A fast, Eudora-style mail client for IMAP and SMTP over TLS, with an encrypted,
portable local archive format. Mail only: no groupware suite, no browser
engine in the app core.

Target: Mageia Linux first. Python + python-manatools. Core library separate
from GUI.

Status: specification phase.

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
