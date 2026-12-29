---
name: mcp-doctor
description: Audit MCP client configurations across Claude Desktop, Claude Code, Cursor, Codex, Gemini CLI, Antigravity, and VS Code for broken paths, Windows cmd wrappers, hardcoded secrets, live stdio/HTTP handshake failures, and tool-schema token bloat.
---

# MCP Doctor Skill

Use this skill when debugging failing Model Context Protocol (MCP) servers, Windows spawn errors, or excessive context token usage from MCP tool schemas.

## Workflow

1. Run a static audit across known clients without executing servers first:
   ```bash
   node bin/mcp-doctor.cjs --json
   ```
2. Target a single client or config file when debugging a specific setup:
   ```bash
   node bin/mcp-doctor.cjs --client claude-code,codex --probe --json
   node bin/mcp-doctor.cjs --file /abs/path/to/config.json --probe
   ```
3. Probe live `stdio` handshakes (`initialize` + `tools/list`, NDJSON or bidirectional `Content-Length`) or opt in to remote Streamable HTTP MCP endpoints (`--probe-remote`), flagging schema bloat above a token budget (remote servers that need environment references are reported as skipped, not failed):
   ```bash
   node bin/mcp-doctor.cjs --probe --timeout 4000 --token-budget 5000
   node bin/mcp-doctor.cjs --file /abs/path/to/config.json --probe-remote --json
   ```
4. Apply fixes safely:
   - Replace bare `npx` / `npm` / `pnpm` / `yarn` / `pnpx` / `bunx` and `.cmd`/`.bat` shims on Windows with `cmd` + `["/c", "<command>", ...]`, and prefer absolute binary paths over relative paths (`RELATIVE_COMMAND_PATH`).
   - Move plaintext API keys, Bearer tokens, or database/URL credentials out of `env`, `headers`, `http_headers`, `args`, or URLs into environment references or secure vaults, and upgrade non-loopback `http://` / `ws://` endpoints to `https://` / `wss://`.
   - For Claude Code (`~/.claude.json`), check both root `mcpServers` and per-project `projects.<path>.mcpServers` (honoring `disabledMcpServers`). Use `--project <path>` or run from the project directory when probing project-scoped servers so other projects are skipped safely.
   - Use `--strict --json` in CI gates to fail with exit code `1` on configuration errors or failed probes.
   - Prune or split high-token MCP servers when `SCHEMA_TOKEN_BLOAT` / `estimatedSchemaTokens` inflates startup context.
