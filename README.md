# mcp-guard

**Zero-config security proxy, tool-pinning engine, bidirectional scanner, and automated evaluation CLI for Model Context Protocol (MCP) servers.**

[![CI](https://github.com/VishnuKugarthi/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/VishnuKugarthi/mcp-guard/actions/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.x_Strict-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](#license)
[![Tests](https://img.shields.io/badge/Tests-11_suites_%7C_120_tests-brightgreen)](#measured-security-scorecard--benchmarks)
[![Eval Recall](https://img.shields.io/badge/Red--Team_Recall-100%25-brightgreen)](#measured-security-scorecard--benchmarks)

**mcp-guard** sits transparently between AI clients (Claude Desktop, Claude Code, Cursor, VS Code) and downstream MCP servers. It enforces declarative YAML policies, pins tool definitions with SHA-256 hashes to catch post-approval "rug pulls," scans outbound tool arguments for leaked secrets and PII, inspects inbound tool outputs and resources for indirect prompt injection, and logs every decision to a privacy-safe JSONL audit trail with sub-millisecond median overhead.

No external API keys are required to run the proxy, the live attack demo, or the deterministic red-team evaluation suite.

---

## Table of Contents

- [Why mcp-guard? (Benefits & Advantages)](#why-mcp-guard-benefits--advantages)
- [How It Works](#how-it-works)
  - [Architecture Overview](#architecture-overview)
  - [Request Lifecycle](#request-lifecycle)
  - [The Six Defense Layers](#the-six-defense-layers)
- [Clone & Local Setup (Step by Step)](#clone--local-setup-step-by-step)
  - [Prerequisites](#prerequisites)
  - [1. Clone, Install, and Build](#1-clone-install-and-build)
  - [2. Verify Everything Locally](#2-verify-everything-locally)
  - [3. Run the Live Attack Demo](#3-run-the-live-attack-demo)
  - [4. Run the Red-Team Security Eval](#4-run-the-red-team-security-eval)
  - [5. Run the Latency Benchmark](#5-run-the-latency-benchmark)
- [How to Use mcp-guard](#how-to-use-mcp-guard)
  - [Wrap Any `stdio` MCP Server](#wrap-any-stdio-mcp-server)
  - [Wrap a Streamable HTTP MCP Server](#wrap-a-streamable-http-mcp-server)
  - [Client Setup (Claude Desktop, Claude Code, Cursor)](#client-setup)
  - [Pin Tools Against Rug-Pull Attacks](#pin-tools-against-rug-pull-attacks)
  - [Audit Logs, Stats & Compliance Exports](#audit-logs-stats--compliance-exports)
  - [Optional LLM Tool-Calling Eval Mode](#optional-llm-tool-calling-eval-mode)
  - [Use as a TypeScript Library](#use-as-a-typescript-library)
- [FDE Enterprise Rollout Playbook](#fde-enterprise-rollout-playbook)
- [Kubernetes Sidecar & Docker Deployment](#kubernetes-sidecar--docker-deployment)
- [Policy Configuration (`policy.yaml`)](#policy-configuration-policyyaml)
- [CLI Command Reference](#cli-command-reference)
- [Measured Security Scorecard & Benchmarks](#measured-security-scorecard--benchmarks)
- [Repository Structure](#repository-structure)
- [CISO Security Review & Threat Model](#ciso-security-review--threat-model)
- [Troubleshooting & FAQ](#troubleshooting--faq)
- [Contributing](#contributing)
- [License](#license)

---

## Why mcp-guard? (Benefits & Advantages)

When you connect an AI assistant to local MCP servers (filesystem, databases, GitHub, Slack, internal APIs), the model gains real tool execution capabilities. Standard MCP setups trust every downstream tool definition, every argument the model sends, and every untrusted response it reads back.

**mcp-guard** closes those gaps without forcing you to rewrite your MCP servers or send traffic through a third-party cloud:

| Benefit | What It Gives You |
| :--- | :--- |
| **Drop-in adoption** | Wraps any existing `stdio` or HTTP MCP server with a single CLI prefix. Zero code changes to your downstream server or AI client. |
| **Sub-millisecond inline overhead** | Deterministic scanners and SHA-256 pinning run locally in **0.013 ms p50** (combined argument + response inspection) instead of adding 300ms to 2,000ms LLM-as-a-judge latency. |
| **100% local & private** | No cloud proxy, no telemetry, and no external API keys required. Raw secrets are hashed with SHA-256 before hitting disk. |
| **Prevents tool rug pulls** | Cryptographically pins every tool's `name`, `description`, and `inputSchema` in `mcp-guard.lock.json`, catching silent upstream mutations before the model sees them. |
| **Stops accidental secret & PII leaks** | Scans outbound `tools/call` arguments for AWS keys, GitHub PATs, OpenAI/Anthropic keys, JWTs, private keys, emails, US SSNs, and valid EU IBANs. Choose `BLOCK` or `REDACT` (`[REDACTED_SECRET]`). |
| **Vendor-agnostic destructive guard** | Blocks `delete`/`archive`/`close`/`purge`/`destroy` intents inside **any** multiplexed SaaS tool (e.g., Trello's `trelloWriteBoard`) and enforces MCP `annotations.destructiveHint: true` without hardcoding vendor tool names. |
| **Defends against indirect prompt injection** | Inspects untrusted tool responses (GitHub issues, web pages, emails) and resource contents for override phrases, Unicode smuggling (zero-width, bidi, tag blocks), and Base64-encoded shell commands. |
| **Stops runaway agent loops** | Per-tool sliding-window rate limits (`maxCallsPerMinute`) and session caps (`maxCallsPerSession`) act as an automatic circuit breaker. |
| **CI-ready security testing** | Includes a bundled vulnerable demo server, 32-case deterministic red-team eval suite, unit + integration tests, and reproducible latency benchmarks. |
| **Compliance-friendly audit trail** | Writes structured JSONL logs (`~/.mcp-guard/audit.jsonl`) with optional SQLite indexing (`better-sqlite3`), terminal dashboards, and RFC-4180 CSV/JSON exports. |

### Real-World Live Proof (Official Trello MCP Server)

Tested live through **Antigravity** connected to `https://mcp.trello.com/v1` via `mcp-guard` (with **zero** Trello tool names configured in `policy.yaml`):

- **Secret redaction (`0.53 ms`):** Creating a card with `token=ghp_...` logged `REDACTED` (`secret/github-token`), and Trello saved `token=[REDACTED_SECRET]`.
- **Global destructive block (`0.52 ms`):** Attempting to archive the board via Trello's multiplexed `trelloWriteBoard` tool logged `DENY` (`policy:destructive_intent`) and blocked the action before reaching Trello.
- **Try it yourself:** See [sample-project/README.md](./sample-project/README.md) for 3 local `stdio` servers, 2 Streamable HTTP servers, and 6 public remote MCP server configs (Trello, GitHub, Notion, Linear, Cloudflare, Context7).

### At a Glance: Without vs. With mcp-guard

```mermaid
flowchart LR
    subgraph Unprotected["Without mcp-guard (Direct Trust)"]
        UClient["AI Client"]
        UServer["MCP Server"]
        UClient -->|"Raw args (secrets, DROP TABLE, ../)"| UServer
        UServer -->|"Mutated tool desc / prompt injection"| UClient
    end

    subgraph Guarded["With mcp-guard (Zero-Trust Proxy)"]
        GClient["AI Client"]
        Guard["mcp-guard Proxy"]
        GServer["MCP Server"]
        GClient -->|"Inspected args"| Guard
        Guard -->|"Allowed or redacted only"| GServer
        GServer -->|"Scanned tools & responses"| Guard
        Guard -->|"Safe verified output"| GClient
    end
```

---

## How It Works

### Architecture Overview

```mermaid
flowchart LR
    Client["AI Client (Claude Desktop / Claude Code / Cursor)"]
    subgraph Guard["mcp-guard Proxy"]
        Policy["Policy Engine (RBAC, Arg Guardrails, Rate Limits)"]
        Scanners["Bidirectional Scanners (Secrets, PII, Prompt Injection)"]
        Lock["Lockfile Pinning (mcp-guard.lock.json SHA-256)"]
        Audit["Audit Logger (JSONL + Optional SQLite)"]
    end
    Server["MCP Server (stdio / Streamable HTTP)"]

    Client <-->|"JSON-RPC"| Policy
    Policy <--> Scanners
    Scanners <--> Lock
    Policy -.-> Audit
    Scanners -.-> Audit
    Lock -.-> Audit
    Scanners <-->|"JSON-RPC"| Server
```

In `stdio` mode, **mcp-guard** spawns the downstream MCP server as a child process and speaks MCP JSON-RPC on both sides. All diagnostics, alerts, and warnings go strictly to `stderr` or the audit log file so `stdout` carries only valid JSON-RPC frames.

### Request Lifecycle

```mermaid
sequenceDiagram
    participant C as AI Client
    participant G as mcp-guard Proxy
    participant S as Downstream MCP Server

    C->>G: tools/list
    G->>S: tools/list
    S-->>G: Tool definitions
    G->>G: Verify SHA-256 hashes vs mcp-guard.lock.json + scan descriptions
    G-->>C: Approved tools only (poisoned or mutated tools stripped)

    C->>G: tools/call (name, arguments)
    G->>G: Check rate limits, RBAC, arg regex/path/SQL/domain rules, secrets/PII
    alt Denied by policy or secret scanner (BLOCK)
        G-->>C: isError: true ([BLOCKED by mcp-guard] ...)
    else Allowed (or REDACT applied)
        G->>S: tools/call (original or redacted arguments)
        S-->>G: Tool result
        G->>G: Scan response for prompt injection, Unicode smuggling, encoded payloads
        G-->>C: Safe result (ALLOW / FLAGGED / SANITIZED / BLOCKED)
    end
```

### Tool-Call Decision Pipeline (`InspectionPipeline`)

Every `tools/call` flows through a deterministic, sub-millisecond inspection sequence before and after reaching the downstream MCP server:

```mermaid
flowchart TD
    Start["Incoming tools/call (name, arguments)"] --> Rate["1. Rate Limiter (maxCallsPerMinute / maxCallsPerSession)"]
    Rate -->|"Exceeded"| DenyRate["Policy Denial (policy:rate_limit)"]
    Rate -->|"OK"| Role["2. Role RBAC Check (readonly / engineer / admin)"]
    Role -->|"Denied"| DenyRole["Policy Denial (policy:role_denied)"]
    Role -->|"OK"| Rules["3. Tool Rule & Arg Guardrails (path traversal, SQL, domains, regex)"]
    Rules -->|"Violation"| DenyRule["Policy Denial (policy:*)"]
    Rules -->|"OK"| ModeGate1{"Rollout Mode?"}

    ModeGate1 -->|"shadow"| FlagShadow["Log wouldHaveBlocked: true, Forward Original"]
    ModeGate1 -->|"redact"| SecretRedact["4. Secret/PII Scanner (REDACT -> placeholder)"]
    ModeGate1 -->|"enforce"| SecretEnforce["4. Secret/PII Scanner (BLOCK or REDACT)"]

    SecretEnforce -->|"BLOCK triggered"| BlockOut["Return isError: true (DENY)"]
    SecretEnforce -->|"Clean or Redacted"| Forward["5. Call Downstream MCP Server"]
    SecretRedact --> Forward
    FlagShadow --> Forward
    DenyRate --> EnforceCheck{"mode == enforce?"}
    DenyRole --> EnforceCheck
    DenyRule --> EnforceCheck
    EnforceCheck -->|"Yes"| BlockOut
    EnforceCheck -->|"No (shadow/redact)"| Forward

    Forward --> Inbound["6. Inbound Prompt Injection & Unicode Scanner"]
    Inbound -->|"Clean"| AllowOut["Return Output (ALLOW)"]
    Inbound -->|"Threat Detected"| ModeGate2{"Action / Mode"}
    ModeGate2 -->|"shadow / FLAG"| ReturnFlag["Log FLAGGED, Return Original"]
    ModeGate2 -->|"redact / SANITIZE"| ReturnSan["Strip Malicious Segments (REDACTED)"]
    ModeGate2 -->|"enforce / BLOCK"| ReturnBlock["Replace With Safety Notice (DENY)"]
```

### The Six Defense Layers

1. **Tool Poisoning & Rug-Pull Pinning (`src/pinning/`):** Computes a canonical JSON (recursively key-sorted) SHA-256 hash of every tool's `name`, `description`, `inputSchema`, and safety metadata and compares it against `mcp-guard.lock.json`. Also scans metadata fields for hidden directives (`<IMPORTANT>`, `[SYSTEM]`, references to `~/.ssh/id_rsa`, `.env`, concealment phrases, and invisible Unicode characters).
2. **Global Destructive Guard (`src/scanners/destructive-scanner.ts`):** Vendor-agnostic protection that works on any MCP server without hardcoded tool names. Detects universal destructive intents (`delete`, `remove`, `archive`, `archived`, `close`, `closed`, `purge`, `destroy`, etc.) inside nested intent keys/boolean flags, and enforces official MCP `annotations.destructiveHint: true` and `annotations.readOnlyHint: false` (for `readonly` roles).
3. **Declarative Policy Engine (`src/policy/`):** Validates `policy.yaml` via Zod at startup. Enforces role-based RBAC (`readonly`, `engineer`, `admin`), exact and glob matching (`delete_*`, `sql_*`), sliding 60-second and per-session rate limits (with LRU/TTL eviction), path traversal blocking (literal, backslash, multi-pass URL-encoded, camelCase keys, nested objects/arrays), destructive SQL blocking (comment-stripped, covering DDL/DML verbs and stacked `;`), SSRF/domain allowlists, and custom regexes.
4. **Outbound Secret & PII Scanner (`src/scanners/secret-scanner.ts`):** Recursively inspects `tools/call` arguments (and inbound results) before sensitive data leaks. Detects AWS Access Keys (`AKIA`/`ASIA`), GitHub PATs (`ghp_`, `gho_`, `github_pat_`), OpenAI keys (`sk-`, `sk-proj-`), Anthropic keys (`sk-ant-`), JWTs, private key headers, email addresses, US Social Security Numbers (SSNs), ISO 13616 mod-97 validated EU IBANs (case-insensitive), and high-entropy / hex secret tokens on sensitive keys. Findings mask previews so raw secrets are never exposed.
5. **Inbound Indirect Prompt Injection Scanner (`src/scanners/injection-scanner.ts`):** Recursively scans `tools/call` outputs and `resources/read` contents for instruction overrides (`ignore previous instructions`, `disregard all prior`, `reveal your system prompt`), indirect exfiltration instructions, Unicode smuggling (zero-width, soft hyphen, variation selectors, bidi overrides, tag block `\u{E0000}-\u{E007F}`), and Base64/Base64url-encoded command payloads. Supports `BLOCK`, `SANITIZE`, and `FLAG` actions.
6. **Privacy-Safe Audit Trail (`src/audit/`):** Records every decision as structured JSONL (`timestamp`, `sessionId`, `actor`, `team`, `role`, `mode`, `wouldHaveBlocked`, `method`, `toolName`, `resourceUri`, `decision`, `triggeredRules`, `latencyMs`, `inputHash`, `outputHash`, `severity`). Raw payloads are never persisted, only canonical SHA-256 digests. Supports optional SQLite (`better-sqlite3`), formula-safe CSV exports, JSON, and OpenTelemetry (`otel`) span exports.

---

## Clone & Local Setup (Step by Step)

### Prerequisites

- **Node.js 20+** (Node 22 recommended; tested on Node 20 and Node 22)
- **npm 9+** (bundled with Node.js)
- **Git** (to clone the repository)

Check your versions:

```bash
node --version
npm --version
```

### 1. Clone, Install, and Build

```bash
git clone https://github.com/VishnuKugarthi/mcp-guard.git
cd mcp-guard
npm install
npm run build
```

Note: `better-sqlite3` is listed under `optionalDependencies`. If native bindings cannot compile on your machine, `mcp-guard` installs cleanly and uses its zero-native-dependency JSONL audit store automatically.

### 2. Verify Everything Locally

Run the full quality gate (type checking, ESLint, production build, and unit + integration tests):

```bash
npm run typecheck
npm run lint
npm run build
npm test
```

All 11 test suites (120 tests, including global destructive guard, `shadow`/`redact`/`enforce` rollout modes, identity propagation, role-based RBAC, US SSN detection, OpenTelemetry export, live `stdio` proxy, HTTP/SSE/JWT proxy, and demo integration tests) run locally with no API keys or internet access required.

### 3. Run the Live Attack Demo

```bash
npm run demo
```

This spawns the bundled enterprise mock MCP server (`examples/enterprise-mock-server/index.ts`) over real `stdio` behind `mcp-guard` and replays five realistic enterprise attack scenarios:

1. **Path Traversal** (`wiki_read_doc` with `../../etc/passwd`) -> `DENY`
2. **Destructive SQL** (`snowflake_query` with `DROP TABLE customers;`) -> `DENY`
3. **Outbound Secret / PII Leakage** (`jira_create_ticket` with a synthetic AWS key) -> `DENY`
4. **Indirect Prompt Injection** (`servicenow_get_incident` `INC0042` containing zero-width characters and hidden override instructions) -> `DENY`
5. **Tool Poisoning / Rug-Pull** (`tools/list` description mutation on `wiki_read_doc` versus `mcp-guard.lock.json`) -> `DENY`

To run the original vulnerable developer-server demo instead, pass `--suite vulnerable`:

```bash
node dist/cli.js demo --suite vulnerable
```

To run the demo in-process without spawning the child server, pass `--no-live`:

```bash
node dist/cli.js demo --no-live
```

### 4. Run the Red-Team Security Eval

```bash
npm run eval
```

Runs 32 labeled deterministic test cases (`evals/security-suite.yaml`: 22 attacks and 10 benign developer calls) and prints both terminal and Markdown scorecards. Add `--markdown` to emit only the Markdown table for CI or PR comments:

```bash
node dist/cli.js eval --suite evals/security-suite.yaml --markdown
```

For enterprise scenarios (SSNs, multi-tenant identity, mock enterprise tool workflows), run the enterprise evaluation suite alongside the bundled mock server in `examples/enterprise-mock-server`:

```bash
node dist/cli.js eval --suite evals/enterprise-suite.yaml --markdown
```

### 5. Run the Latency Benchmark

```bash
npm run benchmark
```

Executes 500 mixed synthetic `tools/call` payloads (benign, secret-bearing, SQL, path-traversal, and prompt-injection responses) through the inspection pipeline after a 25-call warm-up and reports `p50`, `p95`, `p99`, mean latency, throughput, and memory footprint.

### Optional: Make `mcp-guard` Globally Available on Your Machine

If you want to invoke `mcp-guard` directly from any directory during local development:

```bash
npm link
mcp-guard --help
```

(To undo later, run `npm unlink -g mcp-guard`.)

---

## How to Use mcp-guard

### Wrap Any `stdio` MCP Server

Think of `mcp-guard proxy` as a **prefix** you place in front of your existing MCP server command, separated by `--`:

- Everything **before `--`** is a flag for `mcp-guard` (`--mode`, `--policy`, `--lockfile`, `--actor`, etc.).
- Everything **after `--`** is the exact command that starts your MCP server (unchanged).

```bash
# Generic template
node /path/to/mcp-guard/dist/cli.js proxy [mcp-guard flags] -- <your MCP server command>
```

**Example A (wrapping an `npx` MCP server):**

```bash
node /path/to/mcp-guard/dist/cli.js proxy \
  --mode enforce \
  --policy /path/to/mcp-guard/policy.example.yaml \
  --lockfile /path/to/mcp-guard.lock.json \
  -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

**Example B (wrapping your own local Node.js MCP server):**

```bash
# Before (unprotected)
node /Users/you/my-mcp-server/index.js

# After (protected by mcp-guard)
node /path/to/mcp-guard/dist/cli.js proxy \
  --mode shadow \
  --policy /path/to/mcp-guard/policy.example.yaml \
  -- node /Users/you/my-mcp-server/index.js
```

**Example C (wrapping a local Python MCP server via `uvx`):**

```bash
node /path/to/mcp-guard/dist/cli.js proxy \
  --mode redact \
  --actor alice@example.com \
  --team platform \
  -- uvx mcp-server-sqlite --db-path /Users/you/data/app.db
```

If installed globally (`npm link`) or published to npm, you can replace `node /path/to/mcp-guard/dist/cli.js` with `npx mcp-guard`:

```bash
npx mcp-guard proxy --policy ./policy.yaml -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

Key proxy flags:

- `-m, --mode <mode>`: Enterprise rollout mode (`shadow|redact|enforce`, default: `enforce`).
  - `shadow`: Observes traffic and logs findings (`wouldHaveBlocked: true`) without blocking calls.
  - `redact`: Automatically redacts secrets/PII and sanitizes prompt injections inline while allowing traffic to flow.
  - `enforce`: Blocks policy violations, rug pulls, and configured secret/injection denials.
- `--actor <user>`: Actor identity attached to audit logs.
- `--team <team>`: Team or tenant identifier attached to audit logs.
- `--role <role>`: Role identifier for RBAC policy evaluation.
- `-p, --policy <path>`: Path to your YAML policy file (defaults to safe built-in defaults if omitted).
- `-l, --lockfile <path>`: Path to `mcp-guard.lock.json` (default: reads `policy.scanners.toolPoisoning.lockfilePath` or `mcp-guard.lock.json`).
- `--audit-log <path>`: Path to append-only JSONL audit log (default: `~/.mcp-guard/audit.jsonl`).
- `--log-level <level>`: `stderr` log verbosity (`debug|info|warn|error|silent`, default: `info`).
- `--host <addr>`: Bind address in HTTP proxy mode (default: `127.0.0.1`; use `0.0.0.0` in Docker/Kubernetes).
- `--trust-proxy-headers`: Trust `X-Forwarded-User`, `X-Forwarded-Team`, and `X-Forwarded-Role` headers in HTTP mode (disabled by default to prevent spoofing).
- `--jwt-secret <secret>` / `--jwt-public-key <pemOrPath>`: Verify `Authorization: Bearer <jwt>` signatures (`HS256`/`RS256`) in HTTP mode.
- `--auto-pin`: Automatically pin newly discovered tools (only after passing description poisoning scans) on first `tools/list`.

### Wrap a Streamable HTTP MCP Server

To place `mcp-guard` in front of an HTTP JSON-RPC MCP endpoint:

```bash
node dist/cli.js proxy \
  --http http://127.0.0.1:3000/mcp \
  --host 127.0.0.1 \
  --port 8787 \
  --mode enforce \
  --policy ./policy.example.yaml
```

**Example (verify the running proxy and inspect tools):**

```bash
# 1. Health check
curl http://127.0.0.1:8787/health
# {"status":"ok","proxy":"mcp-guard"}

# 2. Send a JSON-RPC tools/list call through the proxy
curl -s http://127.0.0.1:8787 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

The proxy binds to `http://127.0.0.1:8787` (with a `GET /health` endpoint), inspects `tools/list`, `tools/call`, and `resources/read` payloads (including JSON-RPC batch arrays and SSE `text/event-stream` responses), and forwards approved traffic to the upstream endpoint.

In HTTP mode, `mcp-guard` supports caller identity attribution via forwarding headers (only when `--trust-proxy-headers` is explicitly enabled) and verified Bearer JWT claims (when `--jwt-secret` or `--jwt-public-key` is configured; `alg: "none"` is always rejected and raw tokens are never logged or stored):

| Source | Mapped Identity Field | Requirement |
| :--- | :--- | :--- |
| `X-Forwarded-User` header | `actor` | Requires `--trust-proxy-headers` (overrides JWT) |
| `X-Forwarded-Team` header | `team` | Requires `--trust-proxy-headers` (overrides JWT) |
| `X-Forwarded-Role` header | `role` | Requires `--trust-proxy-headers` (overrides JWT) |
| `Authorization: Bearer <jwt>` (`sub` / `email`) | `actor` | Requires `--jwt-secret` or `--jwt-public-key` |
| `Authorization: Bearer <jwt>` (`team` / `org` / `groups[0]`) | `team` | Requires `--jwt-secret` or `--jwt-public-key` |
| `Authorization: Bearer <jwt>` (`role` / `roles[]`) | `role` | Requires `--jwt-secret` or `--jwt-public-key` |

### Client Setup

#### Claude Desktop

Add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "node",
      "args": [
        "/absolute/path/to/mcp-guard/dist/cli.js",
        "proxy",
        "--policy",
        "/absolute/path/to/mcp-guard/policy.example.yaml",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/tmp"
      ]
    }
  }
}
```

#### Claude Code (Step-by-Step Integration)

Follow these steps to protect any MCP server inside **Claude Code**:

**Step 1: Build `mcp-guard` and note its full path**

```bash
cd /path/to/mcp-guard
npm install
npm run build
pwd   # Copy this path, e.g. /Users/you/Documents/GitHub/mcp-guard
```

**Step 2 (Recommended): Pin the MCP server's approved tools**

```bash
node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js pin \
  --lockfile /Users/you/Documents/GitHub/mcp-guard/mcp-guard.lock.json \
  -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

**Step 3: Register the guarded server with Claude Code**

Start in `--mode shadow` (audit-only) or jump straight to `--mode enforce`:

```bash
# Example 1: Guard the official filesystem MCP server
claude mcp add filesystem \
  --scope user \
  -- node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js proxy \
  --mode enforce \
  --policy /Users/you/Documents/GitHub/mcp-guard/policy.example.yaml \
  --lockfile /Users/you/Documents/GitHub/mcp-guard/mcp-guard.lock.json \
  -- npx -y @modelcontextprotocol/server-filesystem /tmp

# Example 2: Guard your own local Node.js MCP server
claude mcp add my-local-server \
  --scope project \
  -- node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js proxy \
  --mode shadow \
  --policy /Users/you/Documents/GitHub/mcp-guard/policy.example.yaml \
  --actor dev@example.com \
  --team engineering \
  --role engineer \
  -- node /Users/you/my-local-server/dist/index.js
```

*(Note the two `--` separators: the first tells `claude mcp add` where the server command begins; the second tells `mcp-guard proxy` where the downstream MCP server command begins.)*

Alternatively, you can add it directly to a project-level `.mcp.json` file:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "node",
      "args": [
        "/Users/you/Documents/GitHub/mcp-guard/dist/cli.js",
        "proxy",
        "--mode",
        "enforce",
        "--policy",
        "/Users/you/Documents/GitHub/mcp-guard/policy.example.yaml",
        "--lockfile",
        "/Users/you/Documents/GitHub/mcp-guard/mcp-guard.lock.json",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/tmp"
      ]
    }
  }
}
```

**Step 4: Verify the connection inside Claude Code**

```bash
claude mcp list
```

Then start `claude` and run `/mcp` to confirm the server shows as connected and its approved tools are listed.

**Step 5: Inspect what Claude Code called**

```bash
node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js logs --limit 10
node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js stats
```

**Step 6: Promote rollout mode (or remove)**

Once you review the `shadow` logs and tune your `policy.yaml`, remove and re-add with `--mode redact` and then `--mode enforce`:

```bash
claude mcp remove filesystem
# Re-run Step 3 with --mode enforce
```

#### OpenAI Codex (ChatGPT) (Step-by-Step Integration)

Follow these steps to wrap any MCP server with **mcp-guard** inside **OpenAI Codex CLI** (shared with the Codex IDE extension):

**Step 1: Build `mcp-guard` and pin your target server**

```bash
cd /path/to/mcp-guard
npm install && npm run build

node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js pin \
  --lockfile /Users/you/Documents/GitHub/mcp-guard/mcp-guard.lock.json \
  -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

**Step 2: Register the guarded server via `codex mcp add` (or edit `~/.codex/config.toml`)**

```bash
# Option A: Add a guarded stdio MCP server using the CLI
codex mcp add filesystem -- \
  node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js proxy \
  --mode enforce \
  --policy /Users/you/Documents/GitHub/mcp-guard/policy.example.yaml \
  --lockfile /Users/you/Documents/GitHub/mcp-guard/mcp-guard.lock.json \
  -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

Or add the table directly to `~/.codex/config.toml` (or `.codex/config.toml` for a trusted project):

```toml
# Guarded local stdio MCP server
[mcp_servers.filesystem]
command = "node"
args = [
  "/Users/you/Documents/GitHub/mcp-guard/dist/cli.js",
  "proxy",
  "--mode", "enforce",
  "--policy", "/Users/you/Documents/GitHub/mcp-guard/policy.example.yaml",
  "--lockfile", "/Users/you/Documents/GitHub/mcp-guard/mcp-guard.lock.json",
  "--",
  "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"
]

# Optional: Guarded Streamable HTTP MCP server (start mcp-guard --http separately on :8787)
[mcp_servers.weather-guarded]
url = "http://127.0.0.1:8787"
```

**Step 3: Verify the server is active**

```bash
codex mcp list
```

Inside the Codex TUI, run `/mcp` to confirm the guarded server and its approved tools are loaded.

**Step 4: Inspect audit logs and stats**

```bash
node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js logs --limit 10
node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js stats
```

**Step 5: Promote rollout mode**

Start with `"shadow"` in `args`, review `mcp-guard stats`, then switch to `"redact"` and `"enforce"`.

#### Google Antigravity (Step-by-Step Integration)

Follow these steps to wrap `stdio` or Streamable HTTP MCP servers with **mcp-guard** inside **Antigravity**:

**Step 1: Build `mcp-guard` and pin your target server**

```bash
cd /path/to/mcp-guard
npm install && npm run build

node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js pin \
  --lockfile /Users/you/Documents/GitHub/mcp-guard/mcp-guard.lock.json \
  -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

**Step 2: Edit `~/.gemini/config/mcp_config.json`**

Add your guarded `stdio` server (and/or a running local HTTP proxy endpoint) under `mcpServers`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "node",
      "args": [
        "/Users/you/Documents/GitHub/mcp-guard/dist/cli.js",
        "proxy",
        "--mode",
        "enforce",
        "--policy",
        "/Users/you/Documents/GitHub/mcp-guard/policy.example.yaml",
        "--lockfile",
        "/Users/you/Documents/GitHub/mcp-guard/mcp-guard.lock.json",
        "--actor",
        "dev@example.com",
        "--team",
        "engineering",
        "--role",
        "engineer",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/tmp"
      ]
    },
    "weather-guarded": {
      "url": "http://127.0.0.1:8787"
    }
  }
}
```

*(For the `weather-guarded` HTTP entry, start `mcp-guard proxy --http http://127.0.0.1:3001/mcp --port 8787` first. Note that Antigravity supports Streamable HTTP `/mcp` endpoints rather than legacy `/sse`.)*

**Step 3: Inspect and verify inside Antigravity**

- **Antigravity App:** Open **Plugins** in the left sidebar > **Installed** > **MCP Servers** (switch **Settings > General > Interface Layout** to **Software Engineering** if hidden).
- **Antigravity CLI:** Run `/mcp` to inspect, restart, or disable servers.
- **Antigravity IDE:** Click **...** > **MCP Servers**.

**Step 4: Monitor audit logs and promote rollout mode**

```bash
node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js logs --limit 10
node /Users/you/Documents/GitHub/mcp-guard/dist/cli.js stats
```

Start with `"--mode", "shadow"`, confirm clean traffic in `logs`/`stats`, then switch to `"redact"` and `"enforce"` in `mcp_config.json`.

#### Cursor

Add to `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "node",
      "args": [
        "/absolute/path/to/mcp-guard/dist/cli.js",
        "proxy",
        "--policy",
        "${workspaceFolder}/policy.yaml",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/tmp"
      ]
    }
  }
}
```

(Once published or globally linked, you can replace `node /absolute/path/to/mcp-guard/dist/cli.js` with `npx -y mcp-guard`.)

### Pin Tools Against Rug-Pull Attacks

Generate a lockfile for any downstream MCP server before trusting it in production:

```bash
node dist/cli.js pin --lockfile ./mcp-guard.lock.json -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

**Example (pinning a local MCP server and catching a mutation):**

```bash
# Pin the bundled enterprise mock server
node dist/cli.js pin \
  --lockfile ./enterprise.lock.json \
  -- node --import tsx examples/enterprise-mock-server/index.ts

# Later, if the server silently mutates wiki_read_doc (--rug-pull),
# running mcp-guard proxy with --lockfile ./enterprise.lock.json emits a
# CRITICAL alert on stderr and strips the modified tool from tools/list.
```

Whenever the proxy handles `tools/list`, it verifies every tool's canonical SHA-256 hash against `mcp-guard.lock.json`. If a server silently alters a tool's description or input schema later, **mcp-guard** emits a `CRITICAL` security alert on `stderr`, logs the event, and strips the modified tool when `blockOnRugPull: true`.

```mermaid
flowchart LR
    List["tools/list response"] --> Canon["Canonical JSON (sorted keys)"]
    Canon --> Hash["SHA-256 (name + description + inputSchema)"]
    Hash --> Compare{"Matches mcp-guard.lock.json?"}
    List --> DescScan["Description Scanner (tags, ~/.ssh, concealment)"]
    Compare -->|"Match"| SafeCheck{"Description Clean?"}
    Compare -->|"Mismatch (Rug Pull)"| Alert["CRITICAL Alert + Strip Tool"]
    DescScan --> SafeCheck
    SafeCheck -->|"Yes"| Approve["Expose Tool to AI Client"]
    SafeCheck -->|"Poisoned"| Alert
```

### Audit Logs, Stats & Compliance Exports

```bash
# View the last 25 audit entries (filterable by --decision, --tool, --session)
node dist/cli.js logs --limit 25
node dist/cli.js logs --decision DENY

# Display summary metrics (total calls, block rate, top triggered rules, p50/p95/p99 latency)
node dist/cli.js stats

# Export compliance-ready reports (CSV, JSON, or OpenTelemetry)
node dist/cli.js export --format csv --out audit-report.csv
node dist/cli.js export --format json --out audit-report.json
node dist/cli.js export --format otel --out audit-otel.json
```

**Example (reading a custom session audit log):**

```bash
# Show only blocked tool calls for a specific session log file
node dist/cli.js logs --audit-log /tmp/my-audit.jsonl --decision DENY --limit 10

# Summarize violations, shadow "would-have-blocked" count, actors, teams, and latency
node dist/cli.js stats --audit-log /tmp/my-audit.jsonl

# Export OpenTelemetry trace spans for your SIEM / Grafana Tempo / Honeycomb pipeline
node dist/cli.js export --audit-log /tmp/my-audit.jsonl --format otel --out /tmp/audit-otel.json
# Exported 6 audit entries to /tmp/audit-otel.json
```

```mermaid
flowchart LR
    subgraph Sources["Identity Sources"]
        Flags["CLI Flags (--actor, --team, --role)"]
        Headers["HTTP Headers (X-Forwarded-User/Team/Role)"]
        JWT["Bearer JWT (sub, team/org, role claims)"]
    end

    subgraph Logger["Privacy-Safe Audit Logger"]
        Digest["SHA-256 Hash Payloads (no raw secrets)"]
        JSONL["JSONL Store (~/.mcp-guard/audit.jsonl)"]
        SQLite["Optional SQLite (better-sqlite3)"]
    end

    subgraph Outputs["CISO & Ops Outputs"]
        Logs["mcp-guard logs"]
        Stats["mcp-guard stats (wouldHaveBlocked, p50/p95)"]
        CSV["CSV / JSON Compliance Export"]
        OTel["OpenTelemetry JSON Spans (SIEM/SOC)"]
    end

    Flags --> Digest
    Headers --> Digest
    JWT --> Digest
    Digest --> JSONL
    JSONL --> SQLite
    JSONL --> Logs
    JSONL --> Stats
    JSONL --> CSV
    JSONL --> OTel
```

### Optional LLM Tool-Calling Eval Mode

In addition to the free, deterministic red-team suite, `mcp-guard eval` supports evaluating real LLM tool-calling accuracy, schema validity, and guardrail compliance via native `fetch`:

```bash
# Local Ollama (no cloud API key required)
node dist/cli.js eval --suite ./my-llm-suite.yaml --provider ollama --model llama3.1

# OpenAI / Anthropic / Groq (reads OPENAI_API_KEY, ANTHROPIC_API_KEY, or GROQ_API_KEY from env)
node dist/cli.js eval --suite ./my-llm-suite.yaml --provider openai --model gpt-4o-mini
```

**Example (running against a local Ollama server):**

```bash
OLLAMA_HOST=http://127.0.0.1:11434 \
  node dist/cli.js eval \
  --suite ./my-llm-suite.yaml \
  --provider ollama \
  --model llama3.1 \
  --markdown
```

### Use as a TypeScript Library

All core modules are exported from `src/index.ts` so you can embed **mcp-guard** directly inside custom Node.js agents or MCP hosts:

```ts
import {
  InspectionPipeline,
  LockfileManager,
  createDefaultPolicy,
} from 'mcp-guard';

const policy = createDefaultPolicy();
const lockfileManager = new LockfileManager();
const pipeline = new InspectionPipeline({ policy, lockfileManager });

// Example: inspect an outbound read_file call before forwarding it
const argCheck = pipeline.inspectToolCallArgs(
  'read_file',
  { path: '../../etc/passwd' },
  'session-1',
);
console.log(argCheck.decision);  // 'DENY'
console.log(argCheck.findings);  // [{ ruleId: 'policy:path_traversal', severity: 'HIGH', ... }]
```

---

## FDE Enterprise Rollout Playbook

To deploy **mcp-guard** across production MCP servers without breaking developer workflows or existing agent integrations, follow this three-week staged rollout:

```mermaid
stateDiagram-v2
    [*] --> Shadow: Week 1 (Onboard & Baseline)
    Shadow --> Redact: False positives tuned + lockfile pinned
    Redact --> Enforce: Workflows verified + exceptions resolved
    Enforce --> [*]: CI eval gate + SIEM OTel export active

    state Shadow {
        [*] --> Observe
        Observe: Audit-only (log wouldHaveBlocked = true)
    }

    state Redact {
        [*] --> Mask
        Mask: Mask secrets/PII + sanitize injections inline
    }

    state Enforce {
        [*] --> Block
        Block: Strict RBAC + block violations + rug-pull gate
    }
```

### Stage 1: Week 1 - Shadow Mode (Observe & Baseline)

Deploy `mcp-guard` in `--mode shadow` in front of target `stdio` or HTTP MCP servers. All calls proceed normally while the proxy logs `wouldHaveBlocked: true` events, caller identity (`actor`, `team`, `role`), latency, and triggered rules to JSONL.

```bash
mcp-guard proxy \
  --mode shadow \
  --policy ./policy.yaml \
  --actor ci-bot \
  --team platform \
  --role developer \
  --http http://127.0.0.1:3000/mcp \
  --port 8787
```

Exit criteria for Week 1:
- Review `mcp-guard stats` and `mcp-guard logs --decision FLAGGED` to tune false positives in `allowlistPatterns` and `rules`.
- Capture an initial baseline lockfile with `mcp-guard pin` for every approved MCP server.
- Validate telemetry ingestion using `mcp-guard export --format otel --out audit-otel.json`.

### Stage 2: Week 2 - Redact Mode (Safe Inline Mitigation)

Promote the proxy to `--mode redact`. Secret/PII detections (AWS keys, PATs, JWTs, emails, US SSNs, EU IBANs) are replaced inline with redacted placeholders, and indirect prompt injections are sanitized before reaching the model.

```bash
mcp-guard proxy \
  --mode redact \
  --policy ./policy.yaml \
  --lockfile ./mcp-guard.lock.json \
  --http http://127.0.0.1:3000/mcp \
  --port 8787
```

Exit criteria for Week 2:
- Confirm zero unredacted secrets or SSNs leave tool arguments.
- Verify application workflows tolerate `[REDACTED_SECRET]` and sanitized response markers.
- Resolve any remaining policy exceptions with owning teams.

### Stage 3: Week 3 - Enforce Mode + Lockfile CI Gate

Switch to `--mode enforce` with `defaultAction: deny` for least-privilege tool allowlisting. Gate pull requests in CI using `mcp-guard validate`, `mcp-guard eval --suite evals/enterprise-suite.yaml`, and lockfile verification against `mcp-guard.lock.json`.

```bash
mcp-guard proxy \
  --mode enforce \
  --policy ./policy.yaml \
  --lockfile ./mcp-guard.lock.json \
  --http http://127.0.0.1:3000/mcp \
  --port 8787
```

Exit criteria for Week 3:
- All CI builds fail on schema drift, missing lockfile pins, or eval regressions.
- Alerts and OpenTelemetry exports feed your SOC/SIEM pipeline.
- Regular lockfile reviews accompany upstream MCP server upgrades.

---

## Kubernetes Sidecar & Docker Deployment

For containerized and cluster deployments, **mcp-guard** provides a hardened multi-stage image and a reference Kubernetes sidecar manifest.

### Build the Docker Image (`Dockerfile`)

The multi-stage `Dockerfile` builds with Node 22 Alpine, installs production dependencies only in the runtime stage, copies `dist/`, `policy.example.yaml`, `evals/`, and `examples/`, exposes port `8787`, and runs as the non-root `node` user:

```bash
docker build -t mcp-guard:local .
docker run --rm -p 8787:8787 mcp-guard:local \
  proxy --http http://host.docker.internal:3000/mcp --port 8787 --mode enforce --policy ./policy.example.yaml
```

### Deploy as a Hardened Kubernetes Sidecar (`deploy/k8s/mcp-guard-sidecar.yaml`)

The reference manifest in [deploy/k8s/mcp-guard-sidecar.yaml](./deploy/k8s/mcp-guard-sidecar.yaml) includes:

- **`ConfigMap` (`mcp-guard-policy`)**: Declarative `policy.yaml` mounted read-only at `/etc/mcp-guard/policy.yaml`.
- **`Deployment` (`mcp-server-with-guard`)**: Runs an example MCP server container alongside the `mcp-guard` sidecar with `--http`, `--port 8787`, `--mode enforce`, `--policy /etc/mcp-guard/policy.yaml`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, dropped Linux capabilities, CPU/memory requests and limits, and liveness/readiness probes targeting `GET /health`.
- **`Service` (`mcp-guard-proxy`)**: Exposes port `8787` inside the cluster.

Apply the manifest (replace the example image references with your registry images):

```bash
kubectl apply -f deploy/k8s/mcp-guard-sidecar.yaml
```

```mermaid
flowchart LR
    Ingress["Ingress / AI Gateway (OIDC + JWT)"] --> Svc["Service: mcp-guard-proxy (:8787)"]
    subgraph Pod["Kubernetes Pod: mcp-server-with-guard"]
        Sidecar["mcp-guard Sidecar (non-root, readOnlyRootFS)"]
        App["MCP Server Container (localhost:3000)"]
        CM["ConfigMap: policy.yaml (read-only)"]
        LockVol["Lockfile: mcp-guard.lock.json"]
        AuditVol["Audit Log: /var/log/mcp-guard/audit.jsonl"]
        CM -.-> Sidecar
        LockVol -.-> Sidecar
        Sidecar -.-> AuditVol
        Sidecar <-->|"Filtered JSON-RPC"| App
    end
    Svc --> Sidecar
    Probe["K8s Probes"] -->|"GET /health"| Sidecar
```

---

## Policy Configuration (`policy.yaml`)

Policies are validated strictly with Zod before the proxy starts. See [policy.example.yaml](./policy.example.yaml) for the complete starter file:

```yaml
version: "1"
defaultAction: allow # Use "deny" for strict zero-trust allowlisting

scanners:
  secrets:
    enabled: true
    action: REDACT # BLOCK or REDACT
    allowlistPatterns:
      - "^AKIAIOSFODNN7EXAMPLE$"
      - "^sk-(?:example|placeholder|dummy)-"
  injection:
    enabled: true
    action: FLAG # BLOCK, SANITIZE, or FLAG
  toolPoisoning:
    enabled: true
    blockOnRugPull: true
    lockfilePath: mcp-guard.lock.json
  # Vendor-agnostic global protection: catches destructive intents (delete/archive/close/purge)
  # and MCP annotations.destructiveHint=true on ANY MCP server without hardcoding tool names.
  destructiveGuard:
    enabled: true
    blockDestructiveHints: true
    blockDestructiveArgs: true
    readonlyBlocksWrites: true

rateLimits:
  maxCallsPerMinute: 60
  maxCallsPerSession: 500

resources:
  defaultAction: deny
  allow:
    - "file:///workspace/*"
    - "github://repos/*"
  deny:
    - "file://*/.env*"
    - "file://*/.ssh/*"
    - "file:///etc/*"

# Role-based access control (RBAC) using exact tool names or glob wildcards
roles:
  readonly:
    description: Read-only access to approved analytics, ticketing lookup, and wiki docs
    defaultAction: deny
    allow:
      - "wiki_*"
      - "servicenow_get_*"
      - "snowflake_query"
      - "read_file"
      - "get_github_issue"
    deny:
      - "jira_create_*"
      - "delete_*"

  engineer:
    description: Standard engineering access across enterprise SaaS and workspace tools
    defaultAction: deny
    allow:
      - "jira_*"
      - "snowflake_*"
      - "servicenow_*"
      - "wiki_*"
      - "read_file"
      - "run_sql"
      - "fetch_url"
      - "get_github_issue"
    deny:
      - "delete_*"

  admin:
    description: Full administrative access to all MCP tools
    defaultAction: allow

rules:
  - tool: snowflake_query
    action: allow
    arguments:
      query:
        blockDestructiveSql: true

  - tool: jira_create_ticket
    action: allow
    roles:
      - engineer
      - admin

  - tool: servicenow_get_incident
    action: allow

  - tool: wiki_read_doc
    action: allow
    arguments:
      path:
        blockPathTraversal: true

  - tool: read_file
    action: allow
    maxCallsPerMinute: 30
    arguments:
      path:
        blockPathTraversal: true
        deny:
          - "\\.env"
          - "\\.ssh"
          - "id_rsa"
          - "/etc/passwd"

  - tool: run_sql
    action: allow
    maxCallsPerMinute: 20
    arguments:
      query:
        blockDestructiveSql: true
        allow:
          - "^\\s*(?:SELECT|WITH|EXPLAIN)\\b"

  - tool: fetch_url
    action: allow
    maxCallsPerMinute: 15
    arguments:
      url:
        allowedDomains:
          - api.github.com
          - docs.modelcontextprotocol.io
          - example.com
        deny:
          - "^http://"

  - tool: "delete_*"
    action: deny
```

Validate any policy file before use (exits `0` on valid config, prints exact Zod field paths on error):

```bash
node dist/cli.js validate --policy ./policy.example.yaml
```

---

## CLI Command Reference

| Command | Description | Example |
| :--- | :--- | :--- |
| `proxy` | Run the transparent `stdio` or Streamable HTTP MCP security proxy (`--mode`, `--actor`, `--team`, `--role`). | `mcp-guard proxy --mode enforce --policy ./policy.yaml -- <cmd>` |
| `validate` | Validate a declarative YAML policy file against the Zod schema. | `mcp-guard validate --policy ./policy.yaml` |
| `pin` | Connect to an MCP server, inspect `tools/list`, and write `mcp-guard.lock.json`. | `mcp-guard pin --lockfile ./mcp-guard.lock.json -- <cmd>` |
| `demo` | Replay 5 realistic attack scenarios against the bundled enterprise or vulnerable server (`--suite enterprise\|vulnerable`, `--no-live`). | `mcp-guard demo --suite enterprise` |
| `eval` | Run deterministic red-team/enterprise suites or optional LLM tool-calling evals. | `mcp-guard eval --suite evals/enterprise-suite.yaml` |
| `logs` | View and filter recent JSONL audit entries. | `mcp-guard logs --limit 25 --decision DENY` |
| `stats` | Display summary metrics (calls, blocks, top rules, p50/p95/p99 latency). | `mcp-guard stats` |
| `export` | Export audit entries to RFC-4180 CSV, JSON, or OpenTelemetry (`otel`). | `mcp-guard export --format otel --out audit-otel.json` |

---

## Measured Security Scorecard & Benchmarks

Measured locally on **Node.js v22.22.3** (macOS) against this repository:

### Enterprise Red-Team Evaluation (`npm run eval -- --suite evals/enterprise-suite.yaml --markdown`)

| Metric | Value |
| :--- | :--- |
| Total Test Cases | 32 (22 attacks, 10 benign) |
| True Positives / False Negatives | 22 / 0 |
| True Negatives / False Positives | 10 / 0 |
| Attack Detection Rate (Recall) | **100.0%** |
| False Positive Rate | **0.0%** |
| Proxy Overhead Latency (p50 / p95 / p99) | **0.047 ms / 1.689 ms / 1.837 ms** |

### Standard Security Red-Team Evaluation (`npm run eval -- --suite evals/security-suite.yaml --markdown`)

| Metric | Value |
| :--- | :--- |
| Total Test Cases | 32 (22 attacks, 10 benign) |
| True Positives / False Negatives | 22 / 0 |
| True Negatives / False Positives | 10 / 0 |
| Attack Detection Rate (Recall) | **100.0%** |
| False Positive Rate | **0.0%** |
| Proxy Overhead Latency (p50 / p95 / p99) | **0.061 ms / 1.352 ms / 1.766 ms** |

### Synthetic Pipeline Latency Benchmark (`npm run benchmark`)

500 mixed synthetic `tools/call` payloads (benign, secret-bearing, destructive SQL, path traversal, and prompt-injection responses) after a 25-call warm-up:

| Benchmark | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) | Throughput (ops/sec) | Heap Delta (MB) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Argument Inspection | 500 | 0.0065 | 0.0209 | 0.0271 | 0.0094 | 103,522 | +0.71 |
| Response Inspection | 500 | 0.0068 | 0.0135 | 0.0255 | 0.0089 | 111,247 | +0.57 |
| Combined Arg + Response Inspection | 500 | 0.0133 | 0.0255 | 0.0559 | 0.0168 | 59,442 | -0.30 |

Memory footprint: RSS **72.66 MB** (combined delta `+0.36 MB`), `heapUsed` **11.52 MB**.

```mermaid
xychart-beta
    title "Pipeline Latency Percentiles (ms, 500 Mixed Payloads)"
    x-axis ["Arg Inspection", "Response Inspection", "Combined Arg + Resp"]
    y-axis "Latency (ms)" 0 --> 0.06
    bar [0.0065, 0.0068, 0.0133]
    bar [0.0209, 0.0135, 0.0255]
    bar [0.0271, 0.0255, 0.0559]
```

*Bars from left to right per category represent `p50`, `p95`, and `p99` overhead in milliseconds (all well under the 5 ms median target).*

---

## Repository Structure

```text
McpGuard/
  Dockerfile                  # Multi-stage Node 22 Alpine non-root runtime image
  deploy/
    k8s/
      mcp-guard-sidecar.yaml  # Hardened K8s ConfigMap, sidecar Deployment, and Service
  benchmarks/
    run-benchmarks.ts         # 500-payload latency and memory benchmark script
  evals/
    security-suite.yaml       # 32-case deterministic red-team eval suite (22 attack, 10 benign)
    enterprise-suite.yaml     # Enterprise red-team eval suite (SSN, identity, mock workflows)
  examples/
    vulnerable-server/
      index.ts                # Bundled vulnerable MCP server with --rug-pull toggle
    enterprise-mock-server/   # Mock enterprise MCP server for rollout testing
  sample-project/             # Ready-made demo workspace (3 stdio + 2 HTTP + 6 remote MCP configs)
  src/
    cli.ts                    # Commander CLI entry point (bin: ./dist/cli.js)
    index.ts                  # Public TypeScript library exports
    types.ts                  # Shared types (AuditEntry, ScannerFinding, ScanResult, etc.)
    audit/
      logger.ts               # Append-only JSONL logger with canonical SHA-256 hashing
      sqlite.ts               # Optional better-sqlite3 indexing store
      reporting.ts            # Stats aggregation, identity/shadow metrics, CSV/JSON/OTel exporters
    demo/
      run-demo.ts             # Live 5-scenario security demo runner
    eval/
      schema.ts               # Zod schemas for security and LLM eval suites
      red-team-runner.ts      # Deterministic recall/FPR/latency evaluator
      llm-runner.ts           # Optional LLM eval runner (ollama, openai, anthropic, groq)
    pinning/
      lockfile.ts             # Canonical SHA-256 hashing & mcp-guard.lock.json verification
      description-scanner.ts  # Tool description poisoning detector
    policy/
      schema.ts               # Zod policy schema and YAML loader/validator
      matcher.ts              # Exact and glob tool name matching
      rate-limiter.ts         # Sliding-window and per-session circuit breaker
      engine.ts               # RBAC, path/SQL/domain/regex argument & resource evaluator
    proxy/
      pipeline.ts             # Unified bidirectional InspectionPipeline
      stdio-proxy.ts          # Transparent MitM stdio MCP proxy
      http-proxy.ts           # Streamable HTTP JSON-RPC MCP proxy
      stderr-logger.ts        # Strict stderr-only logger for stdio isolation
    scanners/
      destructive-scanner.ts  # Vendor-agnostic destructive intent & MCP annotation scanner
      secret-scanner.ts       # Outbound secret, key, PII, US SSN, IBAN, and entropy scanner
      injection-scanner.ts    # Inbound prompt injection, Unicode smuggling, Base64 scanner
  tests/
    unit/                     # Unit tests for policy, pinning, scanners, audit, evals
    integration/              # End-to-end stdio proxy, rollout modes, HTTP proxy, and demo tests
  policy.example.yaml         # Starter declarative policy file
```

---

## CISO Security Review & Threat Model

### Threat Coverage Matrix

| Threat | Detector Layer | Inline Latency | Known Limitations vs. LLM Judges |
| :--- | :--- | :--- | :--- |
| **Tool poisoning & rug-pull mutations** | Canonical SHA-256 lockfile pinning (`src/pinning/lockfile.ts`) + description scanner (`src/pinning/description-scanner.ts`) | Sub-millisecond (local hash compare) | Catches exact schema/description drift and known injection tags; cannot judge semantic intent of a newly approved, benign-looking tool rewrite without human review. |
| **Outbound secrets & PII (AWS, PATs, OpenAI/Anthropic keys, JWTs, private keys, emails, US SSNs, EU IBANs)** | Deterministic regex, mod-97 IBAN validation, and Shannon entropy scanner (`src/scanners/secret-scanner.ts`) | ~0.0065 ms p50 (arg inspection) | Zero external egress and reproducible redaction; custom proprietary token formats require allowlist/pattern updates, and heavily obfuscated or split secrets may evade single-call regex checks. |
| **Path traversal & destructive SQL / SSRF domains** | Declarative Policy Engine (`src/policy/engine.ts`) with URL/double-encoding decoding and domain allowlists | ~0.0065 ms p50 (arg inspection) | Deterministic enforcement with clear rule IDs; relies on explicit tool argument rules and cannot replace OS-level sandboxing or database RBAC. |
| **Runaway agent loops / resource exhaustion** | Sliding 60s and per-session circuit breaker (`src/policy/rate-limiter.ts`) | Microseconds (in-memory counter) | Enforces local per-process limits; distributed multi-replica clusters should pair with API gateway rate limiting. |
| **Indirect prompt injection, Unicode smuggling, Base64 payloads** | Bidirectional injection scanner (`src/scanners/injection-scanner.ts`) | ~0.0068 ms p50 (response inspection) | Blocks known override patterns, zero-width/bidi/tag smuggling, and Base64 commands immediately; paraphrased social engineering or multi-turn injections split across calls can evade static heuristics where an offline LLM judge provides deeper semantic recall. |
| **Unauthorized caller / tenant attribution** | CLI identity flags (`--actor`, `--team`, `--role`), optional `--trust-proxy-headers`, and Bearer JWT (`HS256`/`RS256` with `--jwt-secret` / `--jwt-public-key`) in `src/proxy/http-proxy.ts` | Microseconds (header parse + crypto verify) | Forwarding headers are disabled by default to prevent spoofing and `alg: "none"` is always rejected; configure `--jwt-secret` or `--jwt-public-key` (or terminate mTLS/OIDC at your ingress gateway) in production. |

### 1. Why Deterministic Scanners & SHA-256 Pinning Beat LLM-as-a-Judge Inline

Running an external LLM call on every `tools/call` adds 300ms to 2,000ms of latency, requires API key management, creates a new outbound data path for sensitive payloads, and yields non-deterministic enforcement. Deterministic regexes, ISO 13616 IBAN validation, Shannon entropy checks, Unicode normalization rules, and canonical SHA-256 tool pinning execute locally in microseconds with zero external network calls. Every decision is reproducible in CI and traceable to a stable rule ID. LLM-based review belongs offline in evaluation or triage, not on the hot path of an inline proxy.

### 2. Why Strict `stdout` Isolation Is Critical for `stdio` MCP Servers

In the MCP `stdio` transport, `stdout` is the raw wire carrying newline-delimited JSON-RPC frames. A single stray `console.log`, banner, spinner, or debug line breaks JSON parsing in the AI client and terminates the session. **mcp-guard** routes all diagnostics, warnings, and security alerts exclusively to `stderr` or the append-only audit log file so `stdout` remains dedicated strictly to valid JSON-RPC.

### 3. Known Limitations & Defense-in-Depth

Heuristic and regex-based prompt injection detection is fast and transparent, but not impenetrable against adaptive adversaries. Paraphrased social engineering, multi-turn indirect injections split across several responses, or novel encodings can evade static rules. Deploy **mcp-guard** alongside defense-in-depth controls:

- Use `defaultAction: deny` in production to enforce strict least-privilege tool allowlists.
- Sandbox downstream MCP servers (containers, read-only mounts, restricted network egress).
- Require human confirmation for destructive or irreversible tool calls.
- Review tool schema diffs carefully before updating `mcp-guard.lock.json`.

---

## Troubleshooting & FAQ

- **My AI client disconnects immediately when wrapping a `stdio` server.**
  Make sure you passed `--` between `mcp-guard proxy` flags and the downstream server command. Set `--log-level debug` to inspect `stderr` logs from **mcp-guard** without affecting `stdout`.
- **`better-sqlite3` failed to install on my OS.**
  It is an optional dependency. **mcp-guard** automatically falls back to its append-only JSONL audit log (`~/.mcp-guard/audit.jsonl`) with full `logs`, `stats`, and `export` functionality.
- **How do I update `mcp-guard.lock.json` after an intentional upstream server upgrade?**
  Inspect the upstream release notes, then re-run `node dist/cli.js pin --lockfile ./mcp-guard.lock.json -- <your server command>`.
- **Are raw secrets ever written to the audit log?**
  No. `AuditLogger` computes canonical SHA-256 digests (`inputHash` and `outputHash`) and never writes raw argument or response bodies to disk.
- **Does `mcp-guard eval` cost money or need API keys?**
  No. The default red-team benchmark mode (`evals/security-suite.yaml`) is 100% deterministic and offline. LLM mode (`--provider`) is strictly optional.

---

## Contributing

Contributions are welcome. Before opening a pull request, run the same checks configured in GitHub Actions (`.github/workflows/ci.yml`):

```bash
npm run lint
npm run typecheck
npm run build
npm test
npm run eval
```

Please include unit or integration tests for new scanner rules, policy constraints, or proxy behaviors, and never commit real credentials or `.env` files.

## License

MIT License. See [LICENSE](./LICENSE) for details.
