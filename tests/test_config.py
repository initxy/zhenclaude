import unittest

from relayaudit.config import ConfigError, build, normalize_base_url


class TestBaseURL(unittest.TestCase):
    def test_accepts_what_people_paste(self):
        for raw, expected in (
                ("https://relay.example/", "https://relay.example"),
                ("relay.example", "https://relay.example"),
                (" https://relay.example/v1 ", "https://relay.example"),
                ("https://relay.example/v1/messages", "https://relay.example"),
                ("https://relay.example/claude/v1/", "https://relay.example/claude"),
                ("https://relay.example:8443/api", "https://relay.example:8443/api"),
                ("http://127.0.0.1:8901", "http://127.0.0.1:8901")):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_base_url(raw), expected)

    def test_rejects(self):
        for bad in ("", "http://relay.example", "ftp://relay.example", "https:///path",
                    "https://user:pass@relay.example", "https://relay.example?x=1",
                    "https://relay.example#frag", "https://relay.example:99999", "https://a b.example",
                    "https://relay.example/\r\nx"):
            with self.subTest(bad=bad), self.assertRaises(ConfigError):
                normalize_base_url(bad)

    def test_plain_http_needs_an_explicit_yes(self):
        self.assertEqual(normalize_base_url("http://relay.example", allow_http=True), "http://relay.example")


class TestBuild(unittest.TestCase):
    def test_defaults(self):
        cfg = build("https://relay.example/", "sk-target-1")
        self.assertEqual((cfg.base_url, cfg.model, cfg.mode), ("https://relay.example", "claude-opus-5-6", "standard"))

    def test_the_key_stays_out_of_repr(self):
        cfg = build("https://relay.example/", "sk-target-1")
        self.assertNotIn("sk-", repr(cfg))

    def test_bad_input_refused(self):
        for kw in ({"key": "  "}, {"key": "short"}, {"key": "sk-有中文-123"}, {"key": "sk-a b-12345"},
                   {"model": "claude opus"}, {"mode": "extreme"}, {"auth": "cookie"}):
            with self.subTest(kw=kw), self.assertRaises(ConfigError):
                build(**{"base_url": "https://relay.example", "key": "sk-target-1", **kw})


if __name__ == "__main__":
    unittest.main()
