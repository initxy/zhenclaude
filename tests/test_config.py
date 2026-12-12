import os
import tempfile
import unittest
from pathlib import Path

from relayaudit.config import (
    ConfigError, build, read_official_key, validate_base_url,
)


class TestValidateBaseURL(unittest.TestCase):
    def test_accepts_https_host_root(self):
        self.assertEqual(validate_base_url("https://relay.example/"),
                         "https://relay.example")

    def test_rejects_http(self):
        with self.assertRaises(ConfigError):
            validate_base_url("http://relay.example")

    def test_rejects_userinfo_query_fragment_and_path(self):
        for bad in ("https://user:pass@relay.example",
                    "https://relay.example?x=1",
                    "https://relay.example#frag",
                    "https://relay.example/v1/messages"):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError):
                    validate_base_url(bad)

    def test_rejects_missing_host(self):
        with self.assertRaises(ConfigError):
            validate_base_url("https:///path")


class TestOfficialKey(unittest.TestCase):
    def test_explicit_wins_over_env(self):
        os.environ["RELAYAUDIT_TEST_KEY"] = "from-env"
        try:
            self.assertEqual(read_official_key("explicit", "RELAYAUDIT_TEST_KEY", None),
                             "explicit")
        finally:
            del os.environ["RELAYAUDIT_TEST_KEY"]

    def test_requires_mode_600_for_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "key"
            path.write_text("from-file")
            os.chmod(path, 0o644)
            with self.assertRaises(ConfigError):
                read_official_key(None, "RELAYAUDIT_NO_ENV", path)
            os.chmod(path, 0o600)
            self.assertEqual(read_official_key(None, "RELAYAUDIT_NO_ENV", path),
                             "from-file")

    def test_missing_file_means_none(self):
        self.assertIsNone(read_official_key(None, "RELAYAUDIT_NO_ENV",
                                            Path("/nonexistent/key")))


class TestBuild(unittest.TestCase):
    def test_builds_config_and_defaults_model(self):
        cfg = build("https://relay.example/", "sk-target", None, None, False)
        self.assertEqual(cfg.target.base_url, "https://relay.example")
        self.assertEqual(cfg.target.model, "claude-opus-5-5")
        self.assertIsNone(cfg.official_key)

    def test_blank_target_key_refused(self):
        with self.assertRaises(ConfigError):
            build("https://relay.example", "  ", None, None, False)


if __name__ == "__main__":
    unittest.main()
