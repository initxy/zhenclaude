"""Official API client: the live count_tokens baseline.

count_tokens bills nothing. The client only ever talks to
api.anthropic.com and only ever sends the probe's own content.
"""

import json

from ..budget import RequestBudget
from ..http import HTTPClient


class OfficialCounter:
    def __init__(self, client: HTTPClient, key: str, budget: RequestBudget):
        self._client = client
        self._key = key
        self._budget = budget

    def count(self, body: dict) -> int | None:
        payload = dict(body)
        payload["stream"] = False
        self._budget.official_request()
        response = self._client.post(
            "/v1/messages/count_tokens",
            {"content-type": "application/json", "anthropic-version": "2023-06-01",
             "x-api-key": self._key, "accept-encoding": "identity"},
            json.dumps(payload).encode())
        if response.status != 200:
            return None
        try:
            return int(json.loads(response.text()).get("input_tokens"))
        except (ValueError, TypeError):
            return None

    def __call__(self, body: dict) -> int | None:
        return self.count(body)
