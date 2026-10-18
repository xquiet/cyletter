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

    def validate(self):
        if not self.name or not self.host or not self.username:
            raise ConfigError("account needs name, host and username")
        if self.security not in SECURITY_MODES:
            raise ConfigError("security must be one of %s" % (SECURITY_MODES,))
        if self.security == "none" and not self.allow_insecure:
            raise ConfigError("security 'none' needs allow_insecure = true")
        if not 0 < int(self.port) < 65536:
            raise ConfigError("invalid port")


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
