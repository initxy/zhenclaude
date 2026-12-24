"""Redaction of every secret the tool handles, applied before anything is
shown, logged or written to a report."""

from typing import Any, Iterable

PLACEHOLDER = "[redacted]"


class Redactor:
    def __init__(self, secrets: Iterable[str]):
        self._secrets = sorted({s for s in secrets if s}, key=len, reverse=True)

    def text(self, value: str) -> str:
        for secret in self._secrets:
            value = value.replace(secret, PLACEHOLDER)
        return value

    def jsonish(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {self.jsonish(k): self.jsonish(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.jsonish(v) for v in value]
        return value
