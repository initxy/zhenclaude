import unittest

from relayaudit.budget import BudgetExceeded, RequestBudget


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class TestRequestBudget(unittest.TestCase):
    def test_target_cap(self):
        budget = RequestBudget(max_target=2, deadline_s=60, clock=FakeClock())
        budget.target_request()
        budget.target_request()
        with self.assertRaises(BudgetExceeded):
            budget.target_request()
        self.assertEqual(budget.target_calls, 2)

    def test_official_calls_separate(self):
        budget = RequestBudget(max_target=1, deadline_s=60, clock=FakeClock())
        budget.target_request()
        for _ in range(5):
            budget.official_request()
        self.assertEqual(budget.official_calls, 5)

    def test_deadline_applies_to_both(self):
        clock = FakeClock()
        budget = RequestBudget(max_target=10, deadline_s=10, clock=clock)
        clock.now += 11
        with self.assertRaises(BudgetExceeded):
            budget.target_request()
        with self.assertRaises(BudgetExceeded):
            budget.official_request()


if __name__ == "__main__":
    unittest.main()
