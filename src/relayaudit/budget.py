"""Request budget: a cap on target calls, one overall deadline, and a
cancel switch. Official calls are counted separately, so the cap always
means requests billed to the endpoint under test.

It also ends the run early when going on would do harm: the vendor's safety
checks refuse, the relay locks the key, or the relay is failing or asks for
time. Whatever was not reached is reported as not run, and the headline says so."""

import time


class BudgetExceeded(RuntimeError):
    pass


class Cancelled(RuntimeError):
    pass


class RequestBudget:
    def __init__(self, max_target: int, deadline_s: float, clock=time.monotonic, cancel=None,
                 max_refusals: int = 2, max_failures: int = 5, max_in_a_row: int = 3):
        if max_target < 1:
            raise ValueError("max_target must be positive")
        self._max_target = max_target
        self._clock = clock
        self._deadline = clock() + deadline_s
        self._cancel = cancel
        self._max_refusals = max_refusals
        self._max_failures, self._max_in_a_row = max_failures, max_in_a_row
        self._in_a_row = 0
        self.refusals = 0
        self.failures = 0
        self.halted: str | None = None
        self.stopped: str | None = None
        self.target_calls = 0
        self.official_calls = 0

    @property
    def cap(self) -> int:
        return self._max_target

    def remaining_s(self) -> float:
        return max(0.0, self._deadline - self._clock())

    def check(self) -> None:
        if self._cancel is not None and self._cancel.is_set():
            raise Cancelled("cancelled")
        if self._clock() > self._deadline:
            self._stop("超过了总时限")
        if self.halted:
            self._stop(self.halted)

    def _stop(self, reason: str) -> None:
        self.stopped = self.stopped or reason
        raise BudgetExceeded(reason)

    def halt(self, reason: str) -> None:
        self.halted = self.halted or reason

    def note_refusal(self) -> None:
        self.refusals += 1
        if self.refusals >= self._max_refusals:
            self.halt(f"官方的安全检查拒绝了 {self.refusals} 次，为了不影响账号就停下了")

    def note_failure(self) -> None:
        """The relay was rate limited, timed out or broke down."""
        self.failures += 1
        self._in_a_row += 1
        if self._in_a_row >= self._max_in_a_row or self.failures >= self._max_failures:
            self.halt("中转一直限流或出错，再发只会添乱，就停下了")

    def note_success(self) -> None:
        self._in_a_row = 0

    def target_request(self) -> None:
        self.check()
        if self.target_calls >= self._max_target:
            self._stop(f"已达到请求数上限（{self._max_target}）")
        self.target_calls += 1

    def official_request(self) -> None:
        self.check()
        self.official_calls += 1
