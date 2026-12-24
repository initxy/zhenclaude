"""The command line, on a terminal and off it."""

import contextlib
import io
import json
import unittest
from functools import partial
from unittest import mock

from relayaudit import cli
from relayaudit.runner import run_audit
from relayaudit.sim import PRESETS, SimClient, SimRelay, SimUpstream
from support import KEY, OFFICIAL


class Terminal(io.StringIO):
    def isatty(self):
        return True


class CommandLine(unittest.TestCase):
    def call(self, *args, preset="honest", stderr=None):
        upstream = SimUpstream(1)
        run = partial(run_audit, target_client=SimClient(SimRelay(upstream, **PRESETS[preset])),
                      official_client=SimClient(upstream), seed=1, sleep=lambda s: None)
        out, err = io.StringIO(), stderr or io.StringIO()
        with mock.patch.object(cli, "run_audit", run), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--base-url", "https://relay.example", "--key", KEY, "--official-key", OFFICIAL, *args])
        return code, out.getvalue(), err.getvalue()

    def test_progress_is_drawn_on_a_terminal_only(self):
        code, out, err = self.call(stderr=Terminal())
        self.assertEqual(code, 0)
        self.assertIn("没发现问题", out)
        self.assertRegex(err, r"\[\d+/约 15\] ")
        self.assertEqual(self.call()[2], "")

    def test_formats_and_exit_code(self):
        code, out, _ = self.call("--format", "json", "--fail-on-anomaly", preset="messy")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["headline"]["verdict"], "anomaly")
        self.assertIn("## ", self.call("--format", "markdown", preset="messy")[1])


if __name__ == "__main__":
    unittest.main()
