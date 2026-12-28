## Summary

Briefly describe what this pull request changes and why.

## Type of Change

- [ ] Bug fix
- [ ] New feature or scanner rule
- [ ] Policy or proxy behavior change
- [ ] Documentation or eval suite update
- [ ] Build, CI, or dependency update

## Checklist

- [ ] `npm run lint` passes
- [ ] `npm run typecheck` passes
- [ ] `npm run build` passes
- [ ] `npm test` passes
- [ ] `npm run eval` passes (and `node dist/cli.js eval --suite evals/enterprise-suite.yaml` if applicable)
- [ ] Added unit/integration tests or eval cases for new behavior
- [ ] No real secrets, `.env` files, or `stdout` debug logs in `stdio` proxy paths
