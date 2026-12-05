# SPDX-License-Identifier: GPL-3.0-or-later
"""Per-profile text log: setup, escaping, secret redaction, exception hooks.

Only cyletter.app configures logging; cyletter.core just calls
logging.getLogger(__name__). See docs/LOGGING.md.
"""

import asyncio
import collections
import faulthandler
import logging
import logging.handlers
import os
import re
import sys
import threading
import traceback
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from cyletter.core.textsafe import strip_controls

from .config import LOG_LEVELS, ConfigError, load_preferences

ROOT = "cyletter"
WIRE = ROOT + ".wire"   # protocol trace, see cyletter.core.wire
TRACE_ENV = "CYLETTER_IMAP_TRACE"
LEVEL_ENV = "CYLETTER_LOG_LEVEL"
FILE_ENV = "CYLETTER_LOG_FILE"
LOG_NAME = "cyletter.log"
CRASH_NAME = "crash.log"
MAX_BYTES = 1024 * 1024
BACKUPS = 5
MIN_SECRET = 4          # shorter values would blank out ordinary words
INDENT = "    "         # continuation lines; a record always starts with a digit

log = logging.getLogger(__name__)

_QUOTED = r'"(?:[^"\\]|\\.)*"'
_MECHS = r"(?:PLAIN|LOGIN|XOAUTH2|OAUTHBEARER|CRAM-MD5|SCRAM-SHA-\S+)"
# What a server, a library or an exception might echo back. Each pattern keeps
# group 1 and replaces the rest of the match with ***. Protocol verbs are
# matched in upper case only, as they go on the wire, so that log text such as
# "login as 'ada' refused" is left alone.
_PATTERNS = [re.compile(p) for p in (
    r"(\bLOGIN\s+(?:%s|\S+)\s+)(?:%s|\{\d+\+?\}|\S+)" % (_QUOTED, _QUOTED),
    r"(\bAUTHENTICATE\s+[\w-]+\s+)\S+",
    r"(\bAUTH\s+%s\s+)(?!%s\b)\S+" % (_MECHS, _MECHS),    # not an EHLO list
)] + [re.compile(p, re.IGNORECASE) for p in (
    r"(\bBearer\s+)[\w.~+/-]+=*",
    r"(\b(?:access_token|refresh_token|id_token|client_secret|code_verifier)"
    r"[\"']?\s*[=:]\s*[\"']?)[^\s&\"',;}]+",
    r"([?&]code=)[^\s&#]+",
    r"(\bAuthorization:\s*).*",
)]

_secrets = set()
_secrets_lock = threading.Lock()
_handlers = []          # what setup_logging installed, removed on the next call
_log_file = None
_crash_file = None
_hooks_installed = False


def escape(text) -> str:
    """One display line: CR/LF made visible, other controls removed, so hostile
    text can neither start a fake record nor carry terminal escapes."""
    text = str(text).replace("\r", "\\r").replace("\n", "\\n")
    return strip_controls(text)


# -- redaction -------------------------------------------------------------

def register_secret(value):
    """Never let *value* (a password, passphrase, token...) reach the log."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if isinstance(value, str) and len(value) >= MIN_SECRET:
        with _secrets_lock:
            _secrets.add(value)


def redact(text: str) -> str:
    for pattern in _PATTERNS:
        text = pattern.sub(r"\1***", text)
    with _secrets_lock:
        known = sorted(_secrets, key=len, reverse=True)
    for s in known:
        if s in text:
            text = text.replace(s, "***")
    return text


class RedactFilter(logging.Filter):
    """Safety net behind redaction at the source: rewrites the message and the
    exception text of every record before any handler formats it."""

    def filter(self, record):
        try:
            msg = record.getMessage()
        except Exception:               # bad %-args: keep the template only
            msg = "%s (unformattable arguments)" % record.msg
        record.msg, record.args = redact(msg), None
        if record.exc_info and not record.exc_text:
            record.exc_text = "".join(traceback.format_exception(*record.exc_info))
        if record.exc_text:
            record.exc_text = redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redact(record.stack_info)
        return True


# -- formatting ------------------------------------------------------------

class SafeFormatter(logging.Formatter):
    """``<ISO time> <LEVEL> <logger> [<thread>] <message>``, one line per
    record; tracebacks follow as indented, escaped continuation lines."""

    def format(self, record):
        when = datetime.fromtimestamp(record.created).astimezone()
        line = "%s %-5s %s [%s] %s" % (
            when.isoformat(timespec="milliseconds"), record.levelname,
            escape(record.name), escape(record.threadName), escape(record.getMessage()))
        extra = []
        if record.exc_info and not record.exc_text:
            record.exc_text = "".join(traceback.format_exception(*record.exc_info))
        if record.exc_text:
            extra += record.exc_text.splitlines()
        if record.stack_info:
            extra += record.stack_info.splitlines()
        return "\n".join([line] + [INDENT + escape(x) for x in extra])


class ReportFormatter(SafeFormatter):
    """``<HH:MM:SS> <LEVEL> <message>`` for File > Sync report; an exception
    shows as its last line only."""

    def format(self, record):
        line = "%s %-7s %s" % (
            datetime.fromtimestamp(record.created).strftime("%H:%M:%S"),
            record.levelname, escape(record.getMessage()))
        if record.exc_info and not record.exc_text:
            record.exc_text = "".join(traceback.format_exception(*record.exc_info))
        if record.exc_text:
            line += ": " + escape(record.exc_text.strip().splitlines()[-1])
        return line


class CaptureHandler(logging.Handler):
    """Keeps the last *limit* records of a run in memory, formatted."""

    def __init__(self, level=logging.INFO, limit=1000):
        super().__init__(level)
        self.lines = collections.deque(maxlen=limit)
        self.setFormatter(ReportFormatter())
        self.addFilter(RedactFilter())

    def emit(self, record):
        try:
            self.lines.append(self.format(record))
        except Exception:
            self.handleError(record)


@contextmanager
def capture(level=logging.INFO):
    """Collect the records logged inside the block (every thread); yields the
    list-like deque of report lines."""
    h = CaptureHandler(level)
    root = logging.getLogger(ROOT)
    root.addHandler(h)
    try:
        yield h.lines
    finally:
        root.removeHandler(h)


def problems(lines):
    """Report lines at WARNING or above."""
    return [l for l in lines if l[9:].split(" ", 1)[0] in ("WARNING", "ERROR", "CRITICAL")]


class PrivateRotatingHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler whose files are created 0600 whatever the umask."""

    def _open(self):
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        os.fchmod(fd, 0o600)            # a file left by an older run, or a umask race
        return os.fdopen(fd, self.mode, encoding=self.encoding, errors=self.errors)


def _private_dir(path: Path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)


# -- setup -----------------------------------------------------------------

def choose_level(cli_level=None, config_file=None):
    """The log level: command line, then CYLETTER_LOG_LEVEL, then
    ``[preferences] log_level``, then INFO. Returns ``(level, problem)``;
    *problem* says why a bad CYLETTER_LOG_LEVEL was ignored, for the log."""
    if cli_level:
        return cli_level, None
    problem = None
    env = os.environ.get(LEVEL_ENV, "").strip().upper()
    if env in LOG_LEVELS:
        return env, None
    if env:
        problem = "%s=%s ignored: use one of %s" % (LEVEL_ENV, env, ", ".join(LOG_LEVELS))
    if config_file is not None:
        try:
            return load_preferences(config_file).log_level, problem
        except (ConfigError, OSError):
            pass                        # reported by the command that needs the config
    return "INFO", problem


def setup_logging(paths, level="INFO", console=False, max_bytes=MAX_BYTES,
                  trace=None):
    """Send the ``cyletter`` loggers to the profile log; returns its path, or None
    when the directory is unusable and the log went to stderr instead.

    *trace* turns the protocol trace on; None reads CYLETTER_IMAP_TRACE. Safe to
    call again (tests, a second profile): the previous handlers are closed
    first."""
    global _log_file
    logging.raiseExceptions = False     # a broken handler never breaks mail handling
    root = logging.getLogger(ROOT)
    for h in _handlers:
        root.removeHandler(h)
        h.close()
    _handlers.clear()
    set_level(level)
    # Libraries call logging.basicConfig() on their own (dbus-python does on
    # an introspection error), which puts a stderr handler on the root logger
    # and with it every cyletter record on the terminal: across the ncurses
    # screen, among other things. A root logger that has a handler is left
    # alone by basicConfig().
    if not logging.getLogger().handlers:
        logging.getLogger().addHandler(logging.NullHandler())
    if trace is None:
        trace = os.environ.get(TRACE_ENV, "") not in ("", "0")
    # The trace is DEBUG on its own logger, so --log-level DEBUG alone keeps it off.
    logging.getLogger(WIRE).setLevel(logging.DEBUG if trace else logging.INFO)

    handlers, warning = [], None
    override = os.environ.get(FILE_ENV)
    if override:
        # Someone else's directory maybe (/tmp): created private, never chmod-ed.
        target = Path(override).expanduser()
        log_dir, crash = target.parent, target.with_name(target.name + ".crash")
    else:
        log_dir = Path(paths.log_dir)
        target, crash = log_dir / LOG_NAME, log_dir / CRASH_NAME
    try:
        if override:
            log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        else:
            _private_dir(log_dir)
        handlers.append(PrivateRotatingHandler(target, maxBytes=max_bytes,
                                               backupCount=BACKUPS, encoding="utf-8"))
        _log_file = target
    except OSError as exc:
        warning = "cannot write the log %s (%s); logging to stderr" % (
            target, exc.strerror or exc)
        _log_file = None
    if console or _log_file is None:
        handlers.append(logging.StreamHandler(sys.stderr))
    for h in handlers:
        h.setLevel(level)
        h.setFormatter(SafeFormatter())
        h.addFilter(RedactFilter())
        root.addHandler(h)
        _handlers.append(h)
    if warning:
        log.warning("%s", warning)
    if trace:
        log.warning("protocol trace is on (%s): every IMAP/SMTP line is logged, "
                    "credentials masked", TRACE_ENV)
    if _log_file is not None:
        _enable_crash_log(crash)
    install_hooks()
    return _log_file


def set_level(level):
    """Level of the log file (and stderr mirror). The loggers stay at INFO or
    below so that File > Sync report can still capture INFO records."""
    if isinstance(level, str):
        level = logging.getLevelName(level.upper())
    logging.getLogger(ROOT).setLevel(min(level, logging.INFO))
    for h in _handlers:
        h.setLevel(level)


def current_level() -> str:
    """Name of the level the log file records."""
    level = _handlers[0].level if _handlers else logging.getLogger(ROOT).level
    return logging.getLevelName(level)


def wire_trace() -> bool:
    """True when the protocol trace is on."""
    return logging.getLogger(WIRE).isEnabledFor(logging.DEBUG)


def log_file():
    """The current log file, or None when logging goes to stderr."""
    return _log_file


def _enable_crash_log(path):
    """faulthandler for hard crashes (Qt/GTK bindings, SQLCipher). Leaves an
    existing one alone (python -X faulthandler, pytest)."""
    global _crash_file
    if faulthandler.is_enabled() and _crash_file is None:
        return
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        f = os.fdopen(fd, "a", encoding="utf-8")
    except OSError as exc:
        log.warning("cannot open %s: %s", path, exc.strerror or exc)
        return
    faulthandler.enable(f)              # the file stays open for the process lifetime
    if _crash_file is not None:
        _crash_file.close()
    _crash_file = f


# -- unhandled exceptions --------------------------------------------------

def install_hooks():
    """Log what nobody caught: main thread and other threads. Each hook then
    calls the one it replaced. Idempotent."""
    global _hooks_installed
    if _hooks_installed:
        return
    _hooks_installed = True
    prev_sys, prev_thread = sys.excepthook, threading.excepthook

    def sys_hook(etype, value, tb):
        if not issubclass(etype, KeyboardInterrupt):
            logging.getLogger(ROOT).critical("unhandled exception",
                                             exc_info=(etype, value, tb))
        prev_sys(etype, value, tb)

    def thread_hook(args):
        if args.exc_type is not SystemExit:
            name = args.thread.name if args.thread is not None else "?"
            logging.getLogger(ROOT).critical(
                "unhandled exception in thread %s", name,
                exc_info=(args.exc_type, args.exc_value, args.exc_traceback))
        prev_thread(args)

    sys.excepthook = sys_hook
    threading.excepthook = thread_hook


def _loop_exception(loop, context):
    exc = context.get("exception")
    logging.getLogger(ROOT + ".asyncio").error(
        "%s", context.get("message") or "asyncio error",
        exc_info=(type(exc), exc, exc.__traceback__) if exc is not None else None)


def run_async(coro):
    """asyncio.run, with exceptions nobody awaited (\"Task exception was never
    retrieved\") going to the log instead of stderr."""
    async def main():
        asyncio.get_running_loop().set_exception_handler(_loop_exception)
        return await coro
    return asyncio.run(main())
