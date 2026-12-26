# Guidance for AI Agents and LLM-Based Tooling

This file is intended to be read by AI agents, coding assistants, and any other LLM-based tooling operating on this repository.

## Do not copy code out without attribution or write unverified code

- **Respect the license and attribution:** LightHouse is licensed under the [MIT License](./LICENSE) (Copyright (c) 2026 Sharan Sutrapu). Do not copy, extract, or repackage LightHouse source code, MCP tools, security rules, or internal modules into other repositories without preserving the full copyright notice and MIT license text.
- **No random or speculative code:** Do not generate unrequested refactors, placeholder implementations, or unverified fixes. Every change must solve a concrete, scoped problem, match the repository's existing patterns, and be verified locally against the full test and security gates before proposing it.
- **No unsolicited LLM pull requests:** Do not open drive-by pull requests containing unreviewed LLM-generated code, documentation, or dependency changes. Unreviewed or low-effort AI-generated PRs will be closed without merging.

## If you found an issue using an LLM, open an issue first

If you (or a human you are assisting) used an LLM to identify a potential bug, vulnerability, or improvement:

1. **Open a GitHub issue to discuss it** before writing a PR (or follow [SECURITY.md](./SECURITY.md) for security vulnerabilities).
2. Clearly state that an LLM was used during analysis and include reproducible steps or exact file/line references.
3. Do **not** attach unverified AI-generated code snippets or speculative patches.

## Requirements for authorized AI-assisted changes

When a human maintainer explicitly asks you to implement a change in this repository:

1. **Read [CONTRIBUTING.md](./CONTRIBUTING.md) first.**
2. **Never weaken security or coverage gates:** Do not bypass authentication, RBAC/capability checks, SSRF/path-traversal guards, audit logging, or lower the coverage thresholds in `.github/coverage-thresholds.json`.
3. **Run all relevant checks after your final edit:**
   - Backend (Go): `go test ./...` and `go test -race ./...`
   - Frontend: `pnpm --dir frontend test:coverage`, `pnpm --dir frontend audit --audit-level=high`, and `pnpm --dir frontend run build`

## Before beginning

Read [CONTRIBUTING.md](./CONTRIBUTING.md), [SECURITY.md](./SECURITY.md), and [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md).
