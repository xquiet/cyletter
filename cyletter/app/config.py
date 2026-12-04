# SPDX-License-Identifier: GPL-3.0-or-later
"""Profile paths and account configuration (plain TOML, no secrets)."""

import logging
import os
import tomllib
from dataclasses import dataclass, fields
from pathlib import Path

log = logging.getLogger(__name__)

SECURITY_MODES = ("tls", "starttls", "none")
MAX_SEND_DELAY = 7 * 24 * 3600       # a held message waits at most a week
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")


class ConfigError(Exception):
    pass


@dataclass
class AccountConfig:
    name: str
    host: str
    username: str
    port: int = 993
    security: str = "tls"
    allow_insecure: bool = False
    email: str = ""                  # sender address; empty = cannot send
    display_name: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: str = "starttls"
    smtp_username: str = ""          # empty = same as IMAP username
    auth: str = "password"           # "password" or "oauth2"
    oauth_provider: str = ""         # google, microsoft or custom
    oauth_client_id: str = ""
    oauth_auth_url: str = ""         # custom provider only
    oauth_token_url: str = ""
    oauth_scope: str = ""
    oauth_mechanism: str = ""        # XOAUTH2 (default) or OAUTHBEARER

    @property
    def can_send(self):
        return bool(self.email and self.smtp_host)

    def oauth(self):
        """The Provider for an oauth2 account (validated)."""
        from cyletter.core.oauth import OAuthError, custom_provider, get_provider
        try:
            if self.oauth_provider == "custom":
                return custom_provider(self.oauth_auth_url, self.oauth_token_url,
                                       self.oauth_scope, self.oauth_mechanism)
            p = get_provider(self.oauth_provider)
            if self.oauth_mechanism:
                from dataclasses import replace
                p = replace(p, mechanism=self.oauth_mechanism)
            p.validate()
            return p
        except OAuthError as exc:
            raise ConfigError(str(exc)) from exc

    def sender_address(self):
        from email.utils import formataddr
        return formataddr((self.display_name, self.email))

    def validate(self):
        if not self.name or not self.host or not self.username:
            raise ConfigError("account needs name, host and username")
        if self.security not in SECURITY_MODES:
            raise ConfigError("security must be one of %s" % (SECURITY_MODES,))
        if self.security == "none" and not self.allow_insecure:
            raise ConfigError("security 'none' needs allow_insecure = true")
        if not 0 < int(self.port) < 65536 or not 0 < int(self.smtp_port) < 65536:
            raise ConfigError("invalid port")
        if self.smtp_security not in SECURITY_MODES:
            raise ConfigError("smtp_security must be one of %s" % (SECURITY_MODES,))
        if self.auth not in ("password", "oauth2"):
            raise ConfigError("auth must be password or oauth2")
        if self.auth == "oauth2":
            if not self.oauth_client_id:
                raise ConfigError("oauth2 needs oauth_client_id")
            if self.security == "none" or self.smtp_security == "none":
                raise ConfigError("oauth2 tokens are never sent in clear text")
            self.oauth()
        if self.smtp_security == "none" and self.smtp_host and not self.allow_insecure:
            raise ConfigError("smtp_security 'none' needs allow_insecure = true")


# What the GUI syncs after the user changed a message (read, flag, move,
# delete): "changed" the folders the change touched plus the inbox, "all"
# every folder of every account, "manual" nothing until the next sync.
SYNC_AFTER_CHANGE = ("changed", "all", "manual")
MAX_SYNC_EVERY = 24 * 60


@dataclass
class Preferences:
    """Profile-wide settings, the [preferences] table of config.toml."""
    delay_send: bool = False         # hold every new message before sending it
    send_delay: int = 60             # seconds a held message waits
    log_level: str = "INFO"          # level of the profile log (LOG_LEVELS)
    sync_after_change: str = "changed"   # what a change to a message syncs
    sync_every: int = 10             # minutes between full syncs; 0: never

    @property
    def default_delay(self):
        return self.send_delay if self.delay_send else 0

    def validate(self):
        if not isinstance(self.delay_send, bool):
            raise ConfigError("delay_send must be true or false")
        check_delay(self.send_delay)
        if self.log_level not in LOG_LEVELS:
            raise ConfigError("log_level must be one of %s" % ", ".join(LOG_LEVELS))
        if self.sync_after_change not in SYNC_AFTER_CHANGE:
            raise ConfigError("sync_after_change must be one of %s"
                              % ", ".join(SYNC_AFTER_CHANGE))
        if isinstance(self.sync_every, bool) or not isinstance(self.sync_every, int) \
                or not 0 <= self.sync_every <= MAX_SYNC_EVERY:
            raise ConfigError("sync_every must be 0 to %d minutes" % MAX_SYNC_EVERY)


def check_delay(seconds):
    """Validate a send delay in seconds; returns it."""
    if isinstance(seconds, bool) or not isinstance(seconds, int) \
            or not 0 <= seconds <= MAX_SEND_DELAY:
        raise ConfigError("send delay must be 0 to %d seconds" % MAX_SEND_DELAY)
    return seconds


@dataclass
class Paths:
    config_file: Path
    archive: Path
    log_dir: Path = None        # default: logs/ next to config_file

    def __post_init__(self):
        if self.log_dir is None:
            self.log_dir = Path(self.config_file).parent / "logs"

    @classmethod
    def default(cls):
        home = os.environ.get("CYLETTER_HOME")
        if home:
            root = Path(home)
            return cls(root / "config.toml", root / "profile.cyletter", root / "logs")
        cfg = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
        data = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
        state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
        return cls(cfg / "cyletter" / "config.toml", data / "cyletter" / "profile.cyletter",
                   state / "cyletter")


def _toml_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    escaped = str(v).replace("\\", "\\\\").replace('"', '\\"')
    escaped = escaped.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return '"%s"' % escaped


def dumps(accounts, prefs=None) -> str:
    out = []
    if prefs is not None and prefs != Preferences():
        out.append("[preferences]")
        out += ["%s = %s" % (f.name, _toml_value(getattr(prefs, f.name)))
                for f in fields(Preferences)]
        out.append("")
    for a in accounts:
        out.append("[[account]]")
        out += ["%s = %s" % (f.name, _toml_value(getattr(a, f.name)))
                for f in fields(AccountConfig)]
        out.append("")
    return "\n".join(out)


def _load(path):
    path = Path(path)
    if not path.exists():
        return {}
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError("%s: %s" % (path, exc)) from exc


def load_preferences(path) -> Preferences:
    raw = _load(path).get("preferences", {})
    if not isinstance(raw, dict):
        raise ConfigError("preferences must be a table")
    extra = set(raw) - {f.name for f in fields(Preferences)}
    if extra:
        raise ConfigError("unknown preferences: %s" % ", ".join(sorted(extra)))
    prefs = Preferences(**raw)
    prefs.validate()
    return prefs


def load_accounts(path) -> list[AccountConfig]:
    data = _load(path)
    known = {f.name for f in fields(AccountConfig)}
    out = []
    for raw in data.get("account", []):
        extra = set(raw) - known
        if extra:
            raise ConfigError("unknown account keys: %s" % ", ".join(sorted(extra)))
        acc = AccountConfig(**raw)
        acc.validate()
        out.append(acc)
    log.debug("%s: %d account(s)", path, len(out))
    return out


def save_accounts(path, accounts):
    _write(path, accounts, load_preferences(path))


def save_preferences(path, prefs):
    prefs.validate()
    _write(path, load_accounts(path), prefs)


def _write(path, accounts, prefs):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(dumps(accounts, prefs), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
