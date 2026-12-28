# On-Call Deployment Runbook

1. Always verify service health via `GET /health` before shifting traffic.
2. Start `mcp-guard` in `--mode shadow` during Week 1 to baseline tool calls.
3. Promote to `--mode redact` in Week 2, then `--mode enforce` in Week 3.
4. Never paste API keys, tokens, or customer PII directly into ticket descriptions.
