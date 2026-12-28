# Security Policy

## Supported Versions

Security fixes are provided for the latest minor release line of `mcp-guard`:

| Version | Supported |
| :--- | :--- |
| 1.0.x | Yes |
| < 1.0.0 | No |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities, scanner bypasses with live impact, or credential-exposure bugs.

Instead, report vulnerabilities privately through one of these channels:

1. **GitHub Security Advisories (preferred):** Open a private report at https://github.com/VishnuKugarthi/mcp-guard/security/advisories/new
2. **Maintainer contact:** Reach out via https://vitk.in/ if GitHub Security Advisories are unavailable.

When reporting, please include:

- A clear description of the issue and its impact
- The affected `mcp-guard` version and Node.js version
- Minimal reproduction steps, synthetic payload, or a failing test case (never send real secrets or production credentials)
- Any suggested mitigation or fix, if you have one

## Response Timeline

- **Acknowledgment:** Within 3 business days
- **Initial triage and severity assessment:** Within 7 business days
- **Fix and coordinated disclosure:** As soon as a verified patch is ready, with credit given to the reporter unless anonymity is requested

## Scope Notes

Out-of-scope reports include:

- Findings requiring the attacker to already hold local write access to `policy.yaml` or `mcp-guard.lock.json`
- Paraphrased social engineering or multi-turn prompt injections already documented as known limitations in `README.md`
- Issues in third-party downstream MCP servers not caused by `mcp-guard`
