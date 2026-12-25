"""Replay sanitized recorded SSE fixtures from tests/fixtures/responses.

No vendor recording is bundled yet. Adding a JSON file described in that
directory automatically includes it here; until then this test is skipped,
while test_sse_fixtures.py covers synthetic documented event sequences.
"""

import json
import unittest
from pathlib import Path

from relayaudit.sse import assemble

FOLDER = Path(__file__).parent / "fixtures" / "responses"


class RecordedResponses(unittest.TestCase):
    def test_every_recorded_fixture(self):
        paths = sorted(FOLDER.glob("*.json"))
        if not paths:
            self.skipTest("没有随仓库提供真实响应录像；可按 fixtures/responses/README.md 添加脱敏样本")
        for path in paths:
            with self.subTest(fixture=path.name):
                data = json.loads(path.read_text(encoding="utf-8"))
                _, problems = assemble(data["events"])
                expected = data.get("expect_problems", [])
                for fragment in expected:
                    self.assertTrue(any(fragment in problem for problem in problems), (fragment, problems))
                if not expected:
                    self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
