# mcp-guard Sample Project

A ready-made demo workspace containing **3 local `stdio` MCP servers**, **2 local Streamable HTTP MCP servers**, **optional public remote MCP endpoints**, and **pre-wired configs for Claude Code, Claude Desktop, and Cursor** so you can showcase `mcp-guard` live in minutes.

## Included Servers

| Server | Transport | Location | Demo Purpose |
| :--- | :--- | :--- | :--- |
| `notes-fs-server` | `stdio` | `servers/stdio/notes-fs-server.ts` | Sandboxed notes (`list_notes`, `read_note`, `write_note`) + `note:///*` resources; test path traversal (`../../etc/passwd`). |
| `data-query-server` | `stdio` | `servers/stdio/data-query-server.ts` | In-memory analytics SQL (`list_tables`, `describe_table`, `query_analytics`); test `SELECT` vs. `DROP TABLE`. |
| `tickets-server` | `stdio` | `servers/stdio/tickets-server.ts` | Support tickets (`list_tickets`, `get_ticket`, `create_ticket`); `TKT-104` has prompt injection + supports `--rug-pull`. |
| `weather-http-server` | Streamable HTTP (`:3001`) | `servers/http/weather-http-server.ts` | JSON + SSE HTTP MCP server (`get_weather`, `list_alerts`, `weather://status`). |
| `docs-http-server` | Streamable HTTP (`:3002`) | `servers/http/docs-http-server.ts` | Docs + URL fetch HTTP MCP server (`search_docs`, `get_doc`, `fetch_external_url`, `doc://poisoned`). |

## How to Hit Public Remote MCP Servers Through `mcp-guard`

You can test **mcp-guard** directly against **6 official, publicly hosted MCP servers** (Trello, GitHub, Notion, Linear, Cloudflare, and Context7):

| Provider | Official Remote MCP URL | Auth | npm Script |
| :--- | :--- | :--- | :--- |
| **Trello** (Boards, Lists, Cards) | `https://mcp.trello.com/v1` | OAuth 2.0 | `npm run guard:remote:trello` |
| **GitHub** (Repos, Issues, PRs) | `https://api.githubcopilot.com/mcp/` | OAuth 2.0 / PAT | `npm run guard:remote:github` |
| **Notion** (Pages, Databases) | `https://mcp.notion.com/mcp` | OAuth 2.0 / Bearer | `npm run guard:remote:notion` |
| **Linear** (Issues, Projects) | `https://mcp.linear.app/mcp/readonly` | OAuth 2.1 / API Key | `npm run guard:remote:linear` |
| **Cloudflare** (API & Docs) | `https://mcp.cloudflare.com/mcp` | OAuth / Remote | `npm run guard:remote:cloudflare` |
| **Context7** (Upstash Live Docs) | `https://mcp.context7.com/mcp` | Bearer API Key | `npm run guard:remote:context7` |

```mermaid
flowchart LR
    Client["AI Client (Claude Code / Cursor / Antigravity)"]
    Guard["mcp-guard proxy (policy + secret/injection scan + audit)"]
    Bridge["npx -y mcp-remote (handles OAuth 2.1 sign-in)"]
    Remote["Public MCP Server (Trello / GitHub / Notion / Linear)"]

    Client <-->|"stdio JSON-RPC"| Guard
    Guard <-->|"inspected JSON-RPC"| Bridge
    Bridge <-->|"HTTPS + OAuth"| Remote
```

### Method 1: Run Directly in Your Terminal

From inside `sample-project/` (after `cd .. && npm run build && cd sample-project && npm install`):

```bash
# Starts mcp-guard in shadow mode wrapping Trello's live MCP server via mcp-remote
npm run guard:remote:trello

# Or any other public server:
npm run guard:remote:github
npm run guard:remote:notion
npm run guard:remote:linear
npm run guard:remote:cloudflare
npm run guard:remote:context7
```

When the command starts, `mcp-remote` automatically opens your browser once to complete OAuth sign-in (for OAuth-protected servers). Because `stdio` MCP servers wait for JSON-RPC messages on `stdin`, the easiest way to actually **send calls** through them is via Method 2 (Claude Code), Method 3 (Cursor/Antigravity/Desktop), or Method 4 (`curl` in `--http` mode).

### Method 2: Connect & Call via Claude Code (Recommended)

```bash
# Example: Guard Trello (Boards, Lists, Cards)
claude mcp add trello-guarded -- \
  node /ABSOLUTE/PATH/TO/mcp-guard/dist/cli.js proxy \
  --mode shadow \
  --policy /ABSOLUTE/PATH/TO/mcp-guard/sample-project/policy.yaml \
  -- npx -y mcp-remote https://mcp.trello.com/v1

# Example: Guard GitHub
claude mcp add github-guarded -- \
  node /ABSOLUTE/PATH/TO/mcp-guard/dist/cli.js proxy \
  --mode shadow \
  --policy /ABSOLUTE/PATH/TO/mcp-guard/sample-project/policy.yaml \
  -- npx -y mcp-remote https://api.githubcopilot.com/mcp/
```

Then verify and invoke it:

1. Run `claude mcp list` and confirm the server is registered.
2. Start `claude` and run `/mcp` to authenticate (OAuth browser window opens on first connect) and confirm tools are loaded.
3. Ask Claude to use a tool, for example: *"List my Trello boards"* or *"List my GitHub repositories"*.
4. In a separate terminal, inspect what `mcp-guard` logged:
   ```bash
   node ../dist/cli.js logs --limit 15
   node ../dist/cli.js stats
   ```
5. Once you are happy with the baseline, remove and re-add with `--mode redact` (masks secrets/PII before leaving your machine) and finally `--mode enforce` (blocks `delete_*`, `remove_*`, and policy violations).

### Method 3: Connect & Call via Cursor, Antigravity, or Claude Desktop

Add this entry to `.cursor/mcp.json` (Cursor), `~/.gemini/config/mcp_config.json` (Antigravity), or `claude_desktop_config.json` (Claude Desktop):

```json
{
  "mcpServers": {
    "trello-guarded": {
      "command": "node",
      "args": [
        "/ABSOLUTE/PATH/TO/mcp-guard/dist/cli.js",
        "proxy",
        "--mode",
        "shadow",
        "--policy",
        "/ABSOLUTE/PATH/TO/mcp-guard/sample-project/policy.yaml",
        "--",
        "npx",
        "-y",
        "mcp-remote",
        "https://mcp.trello.com/v1"
      ]
    },
    "github-guarded": {
      "command": "node",
      "args": [
        "/ABSOLUTE/PATH/TO/mcp-guard/dist/cli.js",
        "proxy",
        "--mode",
        "shadow",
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

### Method 4: Direct `--http` Proxy Mode + `curl` (No `mcp-remote`)

*(Use this for unauthenticated/public endpoints or VPC servers; direct `--http` mode strips inbound `Authorization` headers by default so caller tokens do not leak to untrusted upstreams.)*

```bash
# Terminal 1: Start mcp-guard in HTTP proxy mode
npm run guard:remote:http:cloudflare   # binds http://127.0.0.1:8791

# Terminal 2: Verify health and send a JSON-RPC tools/list request
curl http://127.0.0.1:8791/health

curl -s http://127.0.0.1:8791 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

*(Same pattern works for Context7 with `npm run guard:remote:http:context7` on port `8790`.)*

See [remote-endpoints.md](./remote-endpoints.md) for the full reference notes.

## Quick Start

1. Make sure the parent `mcp-guard` project is built:
   ```bash
   cd .. && npm install && npm run build
   cd sample-project
   ```
2. Install sample project dependencies:
   ```bash
   npm install
   ```
3. Validate the ready-made policy:
   ```bash
   npm run validate
   ```
4. Pin the 3 local `stdio` servers into lockfiles:
   ```bash
   npm run pin:all
   ```
5. Run the end-to-end guarded smoke test client against all 3 `stdio` servers:
   ```bash
   npm run test:guarded
   ```

## Running the Local Streamable HTTP Servers Through `mcp-guard`

Open two terminals (one for the server, one for `mcp-guard`):

```bash
# Terminal 1: start the Weather HTTP MCP server on :3001
npm run start:weather

# Terminal 2: start mcp-guard proxy on :8787
npm run guard:http:weather
```

Test it:

```bash
curl http://127.0.0.1:8787/health
curl -s http://127.0.0.1:8787 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"tokyo"}}}'
```

For the Docs HTTP MCP server (`:3002` guarded on `:8788`), run `npm run start:docs` and `npm run guard:http:docs`, then try fetching `doc://poisoned` to see `mcp-guard` block indirect prompt injection over HTTP.

## Using With AI Clients

- **Claude Code:** Already pre-wired via `.mcp.json` inside `sample-project/`. Open this directory in Claude Code or run `claude mcp list`.
- **Claude Desktop:** Copy `claude_desktop_config.example.json` into your `claude_desktop_config.json` and replace `/ABSOLUTE/PATH/TO/mcp-guard` with your real path.
- **Cursor:** Already pre-wired via `.cursor/mcp.json`.

## Demo Ideas

- **Shadow vs. Enforce:** Run `notes-fs-server` with `--mode shadow` and pass `../../etc/passwd` to show `wouldHaveBlocked: true` in logs without breaking calls, then switch to `--mode enforce`.
- **Secret Redaction:** Call `create_ticket` with `token=ghp_...` and show `mcp-guard` automatically masking it to `[REDACTED_SECRET]`.
- **Rug-Pull Detection:** Run `npm run pin:tickets`, then launch `tickets-server.ts --rug-pull` behind `mcp-guard` to trigger a `CRITICAL` alert and strip the tampered `get_ticket` tool.
