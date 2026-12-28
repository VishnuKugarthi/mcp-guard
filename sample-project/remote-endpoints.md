# Public Remote MCP Servers (Live Real-World Demos)

In addition to the 5 local sample servers (3 `stdio` + 2 Streamable HTTP), you can test **mcp-guard** directly in front of **6 official, publicly hosted MCP servers**.

| Provider | Official Remote MCP URL | Auth | Ready-Made Script |
| :--- | :--- | :--- | :--- |
| **Trello** (Boards, Lists, Cards) | `https://mcp.trello.com/v1` | OAuth 2.0 | `npm run guard:remote:trello` |
| **GitHub** (Repos, Issues, PRs) | `https://api.githubcopilot.com/mcp/` | OAuth 2.0 / PAT | `npm run guard:remote:github` |
| **Notion** (Pages, Databases) | `https://mcp.notion.com/mcp` | OAuth 2.0 / Bearer | `npm run guard:remote:notion` |
| **Linear** (Issues, Projects) | `https://mcp.linear.app/mcp/readonly` *(full: `/mcp`)* | OAuth 2.1 / API Key | `npm run guard:remote:linear` |
| **Cloudflare** (API & Docs) | `https://mcp.cloudflare.com/mcp` | OAuth / Remote | `npm run guard:remote:cloudflare` |
| **Context7** (Upstash Live Docs) | `https://mcp.context7.com/mcp` | Bearer API Key | `npm run guard:remote:context7` |

## Why `npx -y mcp-remote` for OAuth/PAT Servers?

Most production SaaS MCP servers require OAuth 2.1 browser sign-in or a Bearer token. Wrapping `npx -y mcp-remote <URL>` inside `mcp-guard proxy` gives you **two wins immediately**:

1. `mcp-remote` handles the official OAuth 2.1 browser handshake and token refresh cleanly.
2. `mcp-guard` sits right between your AI client and `mcp-remote`, inspecting every `tools/list`, `tools/call`, and `resources/read` frame locally before anything reaches Trello, GitHub, Notion, or Linear.

*(Note: `mcp-guard`'s direct `--http` mode intentionally strips inbound `Authorization` headers by default so caller tokens do not leak to untrusted upstreams. Use `mcp-remote` for OAuth-authenticated SaaS servers, or use `--http` for local/VPC endpoints and unauthenticated proxies.)*

## Quick Start Examples

### 1. Trello Behind `mcp-guard`

```bash
# Run in shadow mode first (audit-only, zero broken workflows)
npm run guard:remote:trello

# Or register directly in Claude Code
claude mcp add trello-guarded -- \
  node /ABSOLUTE/PATH/TO/mcp-guard/dist/cli.js proxy \
  --mode shadow \
  --policy /ABSOLUTE/PATH/TO/mcp-guard/sample-project/policy.yaml \
  -- npx -y mcp-remote https://mcp.trello.com/v1
```

### 2. GitHub Remote MCP Behind `mcp-guard`

```bash
npm run guard:remote:github
```

In Cursor (`.cursor/mcp.json`) or Antigravity (`~/.gemini/config/mcp_config.json`):

```json
{
  "mcpServers": {
    "github-guarded": {
      "command": "node",
      "args": [
        "/ABSOLUTE/PATH/TO/mcp-guard/dist/cli.js",
        "proxy",
        "--mode",
        "enforce",
        "--policy",
        "/ABSOLUTE/PATH/TO/mcp-guard/sample-project/policy.yaml",
        "--",
        "npx",
        "-y",
        "mcp-remote",
        "https://api.githubcopilot.com/mcp/"
      ]
    }
  }
}
```

### 3. Notion, Linear, Cloudflare & Context7

```bash
npm run guard:remote:notion
npm run guard:remote:linear
npm run guard:remote:cloudflare
npm run guard:remote:context7
```

### 4. Direct Streamable HTTP Proxy Mode (No `mcp-remote`)

```bash
npm run guard:remote:http:cloudflare   # binds http://127.0.0.1:8791
npm run guard:remote:http:context7     # binds http://127.0.0.1:8790

curl http://127.0.0.1:8791/health
```

## Recommended Demo Workflow for Public Servers

1. Start in `--mode shadow` so you can watch real tool names and payloads in `~/.mcp-guard/audit.jsonl`.
2. Inspect what was called:
   ```bash
   node ../dist/cli.js logs --limit 20
   node ../dist/cli.js stats
   ```
3. Pin the server's approved tools into a lockfile (for rug-pull detection) and tighten `policy.yaml` rules for destructive actions (`delete_*`, `remove_*`).
4. Promote to `--mode redact` (mask secrets/PII before sending to Trello/GitHub/Notion!) and finally `--mode enforce`.
