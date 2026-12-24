"""Request budget: a cap on calls, one overall deadline, and a cancel switch.

It also ends the run early when going on would do harm: the vendor's safety
checks refuse, the relay locks the key, or the relay is failing or asks for
time. Whatever was not reached is reported as not run, and the headline says so."""

import time
from collections import Counter


class BudgetExceeded(RuntimeError):
    pass


class Cancelled(RuntimeError):
    pass


class RequestBudget:
    def __init__(self, most: int, deadline_s: float, clock=time.monotonic, cancel=None,
                 max_refusals: int = 2, max_failures: int = 5, max_in_a_row: int = 3):
        if most < 1:
            raise ValueError("the cap must be positive")
        self.cap = most
        self._clock = clock
        self._deadline = clock() + deadline_s
        self._cancel = cancel
        self._max_refusals = max_refusals
        self._max_failures, self._max_in_a_row = max_failures, max_in_a_row
        self._in_a_row = 0
        self.refusals = 0
        self.failures = 0
        self.halted: str | None = None
        self.cause: str | None = None  # the kind of failure behind it, see failures.KINDS
        self._kinds: Counter = Counter()
        self.stopped: str | None = None
        self.sent = 0

    def remaining_s(self) -> float:
        return max(0.0, self._deadline - self._clock())

    def check(self) -> None:
        if self._cancel is not None and self._cancel.is_set():
            raise Cancelled("cancelled")
        if self._clock() > self._deadline:
            self._stop("超过总时限")
        if self.halted:
            self._stop(self.halted)

    def _stop(self, reason: str) -> None:
        self.stopped = self.stopped or reason
        raise BudgetExceeded(reason)

    def halt(self, reason: str, cause: str | None = None) -> None:
        if not self.halted:
            self.halted, self.cause = reason, cause

    def note_refusal(self) -> None:
        self.refusals += 1
        if self.refusals >= self._max_refusals:
            self.halt(f"模型的安全检查拒绝了 {self.refusals} 次")

    def note_failure(self, kind: str = "server") -> None:
        """The relay was rate limited, timed out or broke down."""
        self.failures += 1
        self._kinds[kind] += 1
        self._in_a_row += 1
        if self._in_a_row >= self._max_in_a_row or self.failures >= self._max_failures:
            self.halt("连续限流或出错", self._kinds.most_common(1)[0][0])

    def note_success(self) -> None:
        self._in_a_row = 0

    def request(self) -> None:
        self.check()
        if self.sent >= self.cap:
            self._stop(f"达到请求数上限（{self.cap}）")
        self.sent += 1
