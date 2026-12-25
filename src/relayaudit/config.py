"""Run configuration: target endpoint, key, limits. The key lives in memory only."""

import ipaddress
import math
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .models import DEFAULT_MODEL

MODES = ("standard", "deep")
# Requests an honest relay gets, rounded up. The cap leaves slack for retries.
PLANNED_REQUESTS = {"standard": 22, "deep": 31}
MAX_REQUESTS = {"standard": 32, "deep": 48}
DEFAULT_DEADLINE_S = {"standard": 900.0, "deep": 1800.0}
# Seconds between the end of one reply and the next request. Nothing is ever
# sent side by side, so this keeps a run well below the usual 60 a minute.
PACE_S = 1.0
AUTH_STYLES = ("x-api-key", "bearer")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    base_url: str
    key: str = field(repr=False)
    model: str = DEFAULT_MODEL
    mode: str = "standard"
    auth: str = "x-api-key"
    timeout: float = 120.0
    max_response_bytes: int = 4 * 1024 * 1024
    deadline_s: float | None = None
    # True on a server that takes URLs from strangers: refuse any target that
    # resolves to a private, loopback or otherwise non-public address.
    block_private: bool = False
    # Explicit opt-in modes. Security probes can trigger refusals; fingerprint
    # repeats a small fixed question set. Neither is part of a default run.
    security: bool = False
    fingerprint_samples: int = 0
    context_tokens: int = 65_000
    # Optional independent reference and second-key comparison. Both keys are
    # memory-only and are redacted from the report.
    official_key: str | None = field(default=None, repr=False)
    other_key: str | None = field(default=None, repr=False)
    balance_before: float | None = None
    balance_after: float | None = None
    balance_currency: str = "units"
    repeat: int = 1
    repeat_delay: float = 60.0
    pace_s: float = PACE_S
    request_cap: int | None = None

    @property
    def host(self) -> str:
        return urlsplit(self.base_url).netloc

    @property
    def extra_requests(self) -> int:
        return (3 if self.security else 0) + 6 * self.fingerprint_samples + (3 if self.other_key else 0) \
            + (6 if self.official_key else 0)

    @property
    def planned_requests(self) -> int:
        return PLANNED_REQUESTS[self.mode] + self.extra_requests

    @property
    def max_requests(self) -> int:
        if self.request_cap is not None:
            return self.request_cap
        return MAX_REQUESTS[self.mode] + self.extra_requests

    @property
    def deadline(self) -> float:
        if self.deadline_s:
            return self.deadline_s
        base = DEFAULT_DEADLINE_S[self.mode]
        return base + 45 * self.extra_requests


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normalize_base_url(raw: str, allow_http: bool = False) -> str:
    """Accept what people actually paste: a bare host, a trailing slash, or
    the full endpoint. Returns scheme://host[:port][/prefix]."""
    raw = (raw or "").strip()
    if not raw:
        raise ConfigError("请填写接口地址")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise ConfigError("接口地址格式不正确") from exc
    host = parts.hostname
    if not host or any(c.isspace() or ord(c) < 32 for c in raw):
        raise ConfigError("接口地址格式不正确")
    if parts.scheme not in ("https", "http"):
        raise ConfigError("接口地址必须以 https:// 开头")
    if parts.scheme == "http" and not (allow_http or is_loopback(host)):
        raise ConfigError("接口地址必须是 https，否则 API Key 会明文传输")
    if parts.username is not None or parts.password is not None:
        raise ConfigError("接口地址里不能带用户名或密码，Key 请单独填写")
    if parts.query or parts.fragment:
        raise ConfigError("接口地址里不能带 ? 或 # 之后的内容")
    try:
        host = host.encode("idna").decode() if not host.isascii() else host
    except UnicodeError as exc:
        raise ConfigError("接口地址的域名不正确") from exc
    path = parts.path.rstrip("/")
    for suffix in ("/v1/messages", "/v1"):
        if path.endswith(suffix):
            path = path[: -len(suffix)]
            break
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    return f"{parts.scheme}://{netloc}{path}"


def validate_key(raw: str) -> str:
    key = (raw or "").strip()
    if not key:
        raise ConfigError("请填写 API Key")
    if len(key) < 8:
        raise ConfigError("API Key 过短，请检查是否复制完整")
    if len(key) > 512 or not key.isascii() or any(c.isspace() or ord(c) < 32 for c in key):
        raise ConfigError("API Key 格式不正确：不能包含空格或中文，最长 512 个字符")
    return key


def validate_model(raw: str | None) -> str:
    model = (raw or DEFAULT_MODEL).strip()
    if len(model) > 128 or not model.isascii() or not model.isprintable() or " " in model:
        raise ConfigError("模型名格式不正确")
    return model


def build(base_url: str, key: str, model: str | None = None, *, mode: str = "standard",
          auth: str = "x-api-key", allow_http: bool = False, **limits) -> Config:
    if mode not in MODES:
        raise ConfigError(f"检测模式只能是 {' / '.join(MODES)}")
    if auth not in AUTH_STYLES:
        raise ConfigError(f"鉴权方式只能是 {' / '.join(AUTH_STYLES)}")
    for name in ("official_key", "other_key"):
        if limits.get(name):
            limits[name] = validate_key(limits[name])
    samples = limits.get("fingerprint_samples", 0)
    if not isinstance(samples, int) or isinstance(samples, bool) or not 0 <= samples <= 10:
        raise ConfigError("行为指纹采样次数必须在 0 到 10 之间，0 表示关闭")
    context_tokens = limits.get("context_tokens", 65_000)
    if not isinstance(context_tokens, int) or isinstance(context_tokens, bool) or not 1_000 <= context_tokens <= 1_000_000:
        raise ConfigError("上下文目标长度必须在 1,000 到 1,000,000 token 之间")
    repeat = limits.get("repeat", 1)
    if not isinstance(repeat, int) or isinstance(repeat, bool) or not 1 <= repeat <= 20:
        raise ConfigError("重复轮数必须在 1 到 20 之间")
    delay = limits.get("repeat_delay", 60.0)
    if not isinstance(delay, (int, float)) or isinstance(delay, bool) or not math.isfinite(delay) or not 0 <= delay <= 86_400:
        raise ConfigError("轮间等待必须是 0 到 86400 秒之间的数字")
    for name in ("balance_before", "balance_after"):
        value = limits.get(name)
        if value is not None and (not isinstance(value, (int, float)) or not math.isfinite(value)):
            raise ConfigError(f"{name} 必须是有限数字")
    pace = limits.get("pace_s", PACE_S)
    if not isinstance(pace, (int, float)) or isinstance(pace, bool) or not math.isfinite(pace) or not 0 <= pace <= 300:
        raise ConfigError("请求间隔必须是 0 到 300 秒之间的数字")
    cap = limits.get("request_cap")
    if cap is not None and (not isinstance(cap, int) or isinstance(cap, bool) or not 1 <= cap <= 10_000):
        raise ConfigError("请求上限必须是 1 到 10000 之间的整数")
    return Config(
        base_url=normalize_base_url(base_url, allow_http), key=validate_key(key),
        model=validate_model(model), mode=mode, auth=auth, **limits)
