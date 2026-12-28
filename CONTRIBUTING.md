# Contributing to mcp-guard

Thank you for contributing to `mcp-guard`. Contributions covering bug fixes, new scanner rules, policy enhancements, evaluation cases, and documentation improvements are welcome.

## Development Setup

Prerequisites:

- Node.js 20 or newer (Node 22 recommended)
- npm 9 or newer

Clone the repository and install dependencies:

```bash
git clone https://github.com/VishnuKugarthi/mcp-guard.git
cd mcp-guard
npm install
npm run build
```

## Verification Checks

Before opening a pull request, run the same checks configured in GitHub Actions (`.github/workflows/ci.yml`):

```bash
npm run lint
npm run typecheck
npm run build
npm test
npm run eval
node dist/cli.js eval --suite evals/enterprise-suite.yaml
```

You can check formatting with:

```bash
npm run format:check
```

## Pull Request Guidelines

- Keep pull requests focused on a single change or fix.
- Add unit or integration tests for new scanner rules, policy constraints, or proxy behaviors.
- For new secret, PII, or prompt-injection detections, include both attack cases and benign cases in `evals/` to keep the false-positive rate at 0%.
- Never commit `.env` files, real API keys, private keys, or raw credentials. Always use synthetic placeholders (for example `AKIAIOSFODNN7EXAMPLE`).
- Never write diagnostics or logs to `stdout` inside `stdio` proxy code paths; use `stderr-logger.ts` so `stdout` carries only JSON-RPC frames.

## Reporting Bugs and Requesting Features

- For general bugs and feature ideas, use the templates under `.github/ISSUE_TEMPLATE/`.
- For security vulnerabilities, please follow [SECURITY.md](./SECURITY.md) instead of opening a public issue.

## Code of Conduct

By participating in this project, you agree to follow our [Code of Conduct](./CODE_OF_CONDUCT.md).
