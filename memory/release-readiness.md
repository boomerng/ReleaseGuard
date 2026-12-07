---
name: release-readiness-implementation
description: Release Readiness MCP Server with CLI - secrets scanning, PR hygiene checks, and release brief generation
metadata:
  type: reference
---

Release Readiness MCP server scaffolding complete. Structure:

**Core logic:** `src/checks/index.ts`
- `scanDiffsForSecretsAndInfra()` - Scans staged git diffs for hardcoded secrets/API keys (AWS credentials, GitHub tokens) and high-risk infrastructure changes (wildcard IAM policies, unencrypted storage)
- `checkPRHygiene()` - Verifies conventional commit messages, src/ test coverage, PR diff size (>500 lines)
- `generateReleaseBrief()` - Runs all checks and outputs structured Markdown executive report with PASS/WARN/BLOCK verdict

**MCP Server:** `src/index.ts` - STDIO transport exposing tools via @modelcontextprotocol/server

**CLI:** `src/cli.ts` (run: npx tsx src/cli.ts), entry point at `src/cli-entry.ts`

**Tests:** Vitest in `tests/release-readiness.test.ts` with fixture diffs
