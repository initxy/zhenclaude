"""Redaction of every secret the tool handles, applied before anything is
shown, logged or written to a report."""

import re
from typing import Any, Iterable

PLACEHOLDER = "[redacted]"
KEY_SHAPES = (re.compile(r"sk-ant-[A-Za-z0-9_-]{12,}"), re.compile(r"sk-[A-Za-z0-9_-]{20,}"))


class Redactor:
    def __init__(self, secrets: Iterable[str]):
        self._secrets = sorted({s for s in secrets if s}, key=len, reverse=True)

    def text(self, value: str) -> str:
        for secret in self._secrets:
            value = value.replace(secret, PLACEHOLDER)
        for pattern in KEY_SHAPES:
            value = pattern.sub(PLACEHOLDER, value)
        return value

    def jsonish(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {self.jsonish(k): self.jsonish(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.jsonish(v) for v in value]
        return value
