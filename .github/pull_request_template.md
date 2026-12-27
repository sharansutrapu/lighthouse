## Summary

<!-- Describe what this PR changes and why. Reference any related issue: Fixes #123 -->

## Type of Change

- [ ] Bug fix (`fix:`)
- [ ] New feature (`feat:`)
- [ ] Security hardening (`security:`)
- [ ] Documentation / CI / Refactor (`docs:`, `ci:`, `refactor:`)

## Verification Checklist

- [ ] Added or updated unit/component tests covering the change
- [ ] Backend passes `go test ./...` and `go test -race ./...` without lowering `.github/coverage-thresholds.json`
- [ ] Frontend passes `pnpm --dir frontend test:coverage`, `pnpm --dir frontend audit --audit-level=high`, and `pnpm --dir frontend run build`
- [ ] Checked authorization, input validation, SSRF/path-traversal guards, and audit logging for any new endpoints or MCP tools
- [ ] Read [AGENTS.md](./AGENTS.md) and [CONTRIBUTING.md](./CONTRIBUTING.md)

## AI / LLM Assistance Disclosure

- [ ] No AI/LLM tooling was used, OR all AI-assisted changes were thoroughly reviewed, tested, and verified by me.
