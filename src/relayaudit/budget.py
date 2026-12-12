"""Request budget: at most a fixed number of target calls per run, and one
overall deadline. Official API calls are counted separately so the cap
always means requests billed to the endpoint under test."""

import time


class BudgetExceeded(RuntimeError):
    pass


class RequestBudget:
    def __init__(self, max_target: int, deadline_s: float, clock=time.monotonic):
        if max_target < 1:
            raise ValueError("max_target must be positive")
        self._max_target = max_target
        self._deadline = clock() + deadline_s
        self._clock = clock
        self.target_calls = 0
        self.official_calls = 0

    def _check_deadline(self) -> None:
        if self._clock() > self._deadline:
            raise BudgetExceeded("run deadline exceeded")

    def target_request(self) -> None:
        self._check_deadline()
        if self.target_calls >= self._max_target:
            raise BudgetExceeded(f"target request cap is {self._max_target}")
        self.target_calls += 1

    def official_request(self) -> None:
        self._check_deadline()
        self.official_calls += 1
