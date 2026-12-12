"""Run configuration: target endpoint, keys, limits.

Keys live in memory only. The official key is optional; without it the
signature probe and the real-time baseline cannot run.
"""

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_MODEL = "claude-opus-5-5"
MAX_TARGET_REQUESTS = 15
DEFAULT_TIMEOUT = 60.0
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
OFFICIAL_HOST = "api.anthropic.com"


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    base_url: str
    key: str
    model: str


@dataclass(frozen=True)
class Config:
    target: Target
    official_key: str | None
    json_out: bool
    max_target_requests: int = MAX_TARGET_REQUESTS
    timeout: float = DEFAULT_TIMEOUT
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES


def validate_base_url(raw: str) -> str:
    parts = urlsplit(raw)
    if parts.scheme != "https":
        raise ConfigError("base URL must be https")
    if not parts.netloc:
        raise ConfigError("base URL must name a host")
    if parts.username is not None or parts.password is not None:
        raise ConfigError("base URL must not carry user info; pass the key separately")
    if parts.query or parts.fragment:
        raise ConfigError("base URL must not carry a query or fragment")
    if parts.path not in ("", "/"):
        raise ConfigError("base URL must be the host root, not a path")
    return f"https://{parts.netloc}"


def read_official_key(explicit: str | None, env_name: str, file_path: Path | None) -> str | None:
    if explicit:
        return explicit.strip()
    env_value = os.environ.get(env_name)
    if env_value:
        return env_value.strip()
    if file_path and file_path.is_file():
        mode = file_path.stat().st_mode & 0o777
        if mode not in (0o600, 0o400):
            raise ConfigError(f"{file_path} must be mode 600 (got {mode:o})")
        return file_path.read_text(encoding="utf-8").strip()
    return None


def build(target_url: str, target_key: str, model: str | None,
          official_key: str | None, json_out: bool) -> Config:
    url = validate_base_url(target_url)
    if not target_key.strip():
        raise ConfigError("the target key is required")
    return Config(
        target=Target(base_url=url, key=target_key.strip(), model=model or DEFAULT_MODEL),
        official_key=official_key,
        json_out=json_out,
    )
