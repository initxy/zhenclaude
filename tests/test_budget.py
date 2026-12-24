import unittest

from relayaudit.budget import BudgetExceeded, RequestBudget


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class TestRequestBudget(unittest.TestCase):
    def test_cap(self):
        budget = RequestBudget(2, 60, clock=FakeClock())
        budget.request()
        budget.request()
        with self.assertRaises(BudgetExceeded):
            budget.request()
        self.assertEqual(budget.sent, 2)

    def test_deadline(self):
        clock = FakeClock()
        budget = RequestBudget(10, 10, clock=clock)
        clock.now += 11
        with self.assertRaises(BudgetExceeded):
            budget.request()


if __name__ == "__main__":
    unittest.main()
