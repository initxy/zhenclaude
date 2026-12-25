# Recorded response fixtures

Place **sanitized** real streaming responses here as `.json` files when available. They are never required by the default test suite.

Expected shape:

```json
{
  "source": "official-api-or-relay",
  "recorded_at": "YYYY-MM-DD",
  "model": "claude-opus-5-6",
  "events": [],
  "expect_problems": []
}
```

- `events` is the array of parsed `data:` JSON objects from an SSE stream.
- `expect_problems` is a list of substrings expected in assembly problems; use `[]` for a valid recording.
- Remove API keys, authorization headers, account ids, user ids, organization ids, request ids and private prompt content before committing a fixture.
- Real fixtures complement, but do not replace, the fault-injection simulator. No real vendor recordings are currently bundled in this directory.
