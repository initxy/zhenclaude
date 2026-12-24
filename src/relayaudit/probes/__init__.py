"""Probe families. Each module exposes `run(ctx)`, a generator of findings, so
whatever was decided before a failure is kept."""

import random
from dataclasses import dataclass, field

from ..config import Config
from ..models import ModelProfile
from ..prompts import PromptBank
from ..session import Session


@dataclass
class Context:
    cfg: Config
    profile: ModelProfile
    target: Session
    official: Session | None
    bank: PromptBank
    rng: random.Random
    shared: dict = field(default_factory=dict)

    def token(self, prefix: str = "", length: int = 10) -> str:
        """A random value no relay can predict."""
        return prefix + "".join(self.rng.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789")
                                for _ in range(length))

    def body(self, content, *, max_tokens: int, effort: str | None = "low", **extra) -> dict:
        """One user turn. Low effort keeps thinking from eating the output
        allowance on models that always think."""
        body = {"model": self.cfg.model, "max_tokens": max_tokens, "stream": True,
                "messages": [{"role": "user", "content": content}], **extra}
        if effort and self.profile.effort:
            body["output_config"] = {"effort": effort}
        return body


def tolerance(expected: int) -> int:
    return max(3, int(expected * 0.02))
