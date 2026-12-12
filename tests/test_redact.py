import unittest

from relayaudit.redact import PLACEHOLDER, Redactor


class TestRedactor(unittest.TestCase):
    def test_replaces_every_secret(self):
        redactor = Redactor(["sk-target-1234", "sk-official-5678"])
        text = "target sk-target-1234 and official sk-official-5678"
        self.assertEqual(redactor.text(text),
                         f"target {PLACEHOLDER} and official {PLACEHOLDER}")

    def test_longest_secret_first(self):
        redactor = Redactor(["sk-x", "sk-x-long"])
        self.assertEqual(redactor.text("sk-x-long"), PLACEHOLDER)

    def test_jsonish_recurses(self):
        redactor = Redactor(["secret"])
        value = {"a": ["secret", {"b": "secret"}], "c": 1}
        self.assertEqual(redactor.jsonish(value),
                         {"a": [PLACEHOLDER, {"b": PLACEHOLDER}], "c": 1})

    def test_empty_secrets_are_ignored(self):
        redactor = Redactor(["", "  "])
        self.assertEqual(redactor.text("unchanged"), "unchanged")


if __name__ == "__main__":
    unittest.main()
