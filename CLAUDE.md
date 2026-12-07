
# Project Rules: Release Readiness MCP Server
- Stack: TypeScript (strict mode), Node.js, `@modelcontextprotocol/server`, `zod`.
- CRITICAL MCP RULE: Never use `console.log()` in STDIO transport code; always use `console.error()` so JSON-RPC messages on `stdout` remain clean.
- Architecture: Separate core deterministic checks (`src/checks/`) from MCP tool bindings (`src/tools/`) and CLI entrypoint (`src/cli.ts`) so both MCP clients and standalone CLI users share the exact same logic.
- Testing: Every check must have unit tests in `tests/` using Vitest.

