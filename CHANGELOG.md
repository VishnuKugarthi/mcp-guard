# Changelog

All notable changes to `mcp-guard` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-28

### Added

- Transparent `stdio` and Streamable HTTP JSON-RPC security proxy (`mcp-guard proxy`) with strict `stdout` isolation and `GET /health` endpoint.
- Canonical SHA-256 tool pinning (`mcp-guard pin` and `mcp-guard.lock.json`) and tool description poisoning scanner to block rug-pull mutations.
- Vendor-agnostic global destructive guard detecting universal destructive intents and MCP `annotations.destructiveHint` / `annotations.readOnlyHint` metadata.
- Zod-validated declarative YAML policy engine (`mcp-guard validate`) supporting role-based RBAC, glob matching, sliding-window and session rate limits, path traversal blocking, destructive SQL blocking, domain allowlists, and custom regex rules.
- Bidirectional secret, PII, and prompt-injection scanners supporting AWS keys, GitHub PATs, OpenAI/Anthropic keys, JWTs, private keys, emails, US SSNs, ISO 13616 mod-97 validated EU IBANs, Unicode smuggling, and Base64 payload detection.
- Enterprise rollout modes (`shadow`, `redact`, `enforce`) and caller identity attribution via CLI flags, optional `--trust-proxy-headers`, and verified Bearer JWT (`HS256`/`RS256`).
- Privacy-safe JSONL audit logger with canonical SHA-256 payload digests, optional SQLite indexing (`better-sqlite3`), CLI dashboards (`logs`, `stats`), and CSV/JSON/OpenTelemetry (`otel`) exports.
- Bundled live attack demo (`mcp-guard demo`), deterministic 32-case security and enterprise red-team evaluation suites (`mcp-guard eval`), optional LLM tool-calling eval mode, and 500-payload latency benchmark.
- Hardened multi-stage Docker image (`Dockerfile`), reference Kubernetes sidecar manifest (`deploy/k8s/mcp-guard-sidecar.yaml`), and `sample-project/` demo configurations.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running lint, typecheck, build, CLI smoke test, tests, eval suites, and Docker build on Node 20 and 22.
