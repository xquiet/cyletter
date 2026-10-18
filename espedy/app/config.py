# SPDX-License-Identifier: GPL-3.0-or-later
"""Profile paths and account configuration (plain TOML, no secrets)."""

import os
import tomllib
from dataclasses import dataclass, fields
from pathlib import Path

SECURITY_MODES = ("tls", "starttls", "none")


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
        from espedy.core.oauth import OAuthError, custom_provider, get_provider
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


@dataclass
class Paths:
    config_file: Path
    archive: Path

    @classmethod
    def default(cls):
        home = os.environ.get("ESPEDY_HOME")
        if home:
            root = Path(home)
            return cls(root / "config.toml", root / "profile.espedy")
        cfg = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
        data = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
        return cls(cfg / "espedy" / "config.toml", data / "espedy" / "profile.espedy")


def _toml_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    escaped = str(v).replace("\\", "\\\\").replace('"', '\\"')
    escaped = escaped.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return '"%s"' % escaped


def dumps(accounts) -> str:
    out = []
    for a in accounts:
        out.append("[[account]]")
        out += ["%s = %s" % (f.name, _toml_value(getattr(a, f.name)))
                for f in fields(AccountConfig)]
        out.append("")
    return "\n".join(out)


def load_accounts(path) -> list[AccountConfig]:
    path = Path(path)
    if not path.exists():
        return []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError("%s: %s" % (path, exc)) from exc
    known = {f.name for f in fields(AccountConfig)}
    out = []
    for raw in data.get("account", []):
        extra = set(raw) - known
        if extra:
            raise ConfigError("unknown account keys: %s" % ", ".join(sorted(extra)))
        acc = AccountConfig(**raw)
        acc.validate()
        out.append(acc)
    return out


def save_accounts(path, accounts):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(dumps(accounts), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
