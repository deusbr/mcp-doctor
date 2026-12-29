# mcp-doctor

[![mcp-doctor MCP server](https://glama.ai/mcp/servers/@deusbr/mcp-doctor/badges/score.svg)](https://glama.ai/mcp/servers/@deusbr/mcp-doctor)

[![CI](https://github.com/deusbr/mcp-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/deusbr/mcp-doctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18.0.0-339933?logo=node.js&logoColor=white)](package.json)

Zero-dependency CLI, library, and portable AI Skill (`SKILL.md`) to audit **Model Context Protocol (MCP)** configurations across **Claude Desktop**, **Claude Code**, **Cursor**, **Codex**, **Gemini CLI**, **Antigravity**, and **VS Code**.

## Why?

Setting up MCP servers frequently breaks due to malformed configs, Windows `npx`/`npm`/`pnpm`/`yarn` wrapper omissions (`cmd /c`), missing or relative binary paths, accidental hardcoded secrets, unencrypted remote URLs, and silent token bloat from oversized `tools/list` schemas. `mcp-doctor` catches those issues before your AI session starts.

## Features

- **Multi-Client Config Discovery:** Inspects Claude Desktop, Claude Code (`~/.claude.json`, including per-project `projects.<path>.mcpServers` and `disabledMcpServers`), Cursor (`~/.cursor/mcp.json`), Codex (`config.toml`, parsed via vendored TOML 1.0 parser `smol-toml` with `[[array]]`, `"""multiline"""`, spaced dotted headers, subtables, and `enabled = false`), Gemini CLI (`~/.gemini/settings.json`), Antigravity (`~/.gemini/antigravity/mcp_config.json`), and VS Code (`mcp.json` `"servers"`), or any custom `--file` — with UTF-8 BOM and JSONC (`//`, `/* */`, trailing commas) support.
- **Targeted Filtering (`--client`, `--server`, `--project`):** Audit or probe only specific clients or server entries without unrelated configs failing CI/checks, with strict validation of CLI flags and client IDs. During `--probe` / `--probe-remote`, project-scoped Claude Code entries are only probed for the selected project (`--project` or current working directory), running stdio probes inside that project's directory and skipping other projects.
- **Windows, Path & Transport Diagnostics:** Flags bare `npx`/`npm`/`pnpm`/`yarn`/`pnpx`/`bunx` and `.cmd`/`.bat` shims on Windows, missing absolute paths and relative command paths (`RELATIVE_COMMAND_PATH`), and non-loopback `http://` / `ws://` remote URLs (`INSECURE_HTTP_URL`, `INSECURE_WS_URL`).
- **Secret Hygiene Checks:** Detects hardcoded tokens and credentials (`sk-ant-...`, `sk-or-v1-...`, `sk-...`, `sk_live_/rk_live_...`, `gsk_...`, `xai-...`, `SG....`, `AIza...`, `hf_...`, `ghp_/gho_/ghs_/github_pat_...`, `npm_...`, `xoxb-...`, `AKIA.../ASIA...`, JWTs, Discord webhooks, private keys, `Bearer` tokens, literal `bearer_token`, tokens in URL query strings or usernames, and database/URL credentials with placeholder exemptions) across `env`, `headers`, `http_headers`, `command`, `args`, and remote `url`s. Detected values are redacted, parse errors report only the position, and configured secrets are removed from server `stderr` and error messages. Redaction is pattern-based and best effort: review reports before sharing them, and note that `serverInfo` and tool names from a successful probe are shown as received.
- **Live Stdio & Remote HTTP Handshake Probes (`--probe`, `--probe-remote`):** Executes `initialize` + `tools/list` over both newline-delimited JSON-RPC 2.0 and bidirectional `Content-Length`-framed stdio transports (`--probe`), plus opt-in Streamable HTTP (`application/json` and `text/event-stream`) remote MCP endpoints (`--probe-remote`). The remote probe uses the `initialize`-based revisions (`2025-03-26` to `2025-11-25`, not yet the stateless `2026-07-28` one), never follows redirects, and never reports error text sent by a remote server (only HTTP status and JSON-RPC error codes). Servers that rely on environment references (`${VAR}`, `bearer_token_env_var`, `env_http_headers`) are reported as `skipped` (`env-reference`), because `mcp-doctor` does not read your environment on their behalf. Forwards configured `env` and headers safely, skips `disabled: true` / `enabled = false` entries by default, kills the whole process tree after each stdio probe, handles resource/prompt-only servers without `capabilities.tools`, and flags `SCHEMA_TOKEN_BLOAT` above `--token-budget` (default `5000`).
- **Portable Skill:** Includes [`skill/SKILL.md`](skill/SKILL.md) for Claude Code, Codex, and OpenBot agents.

## Installation

Requires Node.js >= 18. `mcp-doctor` has zero runtime dependencies and is installed from GitHub:

```bash
# As a dev dependency (CLI + library)
npm install --save-dev github:deusbr/mcp-doctor
npx mcp-doctor --help

# Or clone and run directly
git clone https://github.com/deusbr/mcp-doctor.git
cd mcp-doctor
node bin/mcp-doctor.cjs --help
```

> Note: the `mcp-doctor` package name on the npm registry belongs to a different project. Install this tool from the GitHub repository above, not from npm.

## Quick Start

```bash
node bin/mcp-doctor.cjs
node bin/mcp-doctor.cjs --client claude-code --probe --json
node bin/mcp-doctor.cjs --file /path/to/mcp.json --probe-remote --json
node bin/mcp-doctor.cjs --probe --token-budget 3000
node bin/mcp-doctor.cjs --file /path/to/claude_desktop_config.json --probe
```

## CLI Options

| Flag | Description |
| :--- | :--- |
| `--file <path>` | Audit a single JSON or TOML MCP config file |
| `--project <path>` | Project directory for probing project-scoped entries (default: `cwd`) |
| `--client <id[,id...]>` | Filter clients (`claude-desktop`, `claude-code`, `cursor`, `codex`, `gemini-cli`, `antigravity`, `vscode`) |
| `--server <name[,...]>` | Filter MCP server entries by name |
| `--probe` | Run live stdio `initialize` + `tools/list` handshakes |
| `--probe-remote` | Opt-in live Streamable HTTP `initialize` + `tools/list` handshakes for remote `http(s)` servers |
| `--timeout <ms>` | Probe timeout per server in ms (default: `4000`) |
| `--token-budget <n>` | Warn on schema bloat above `n` tokens (default: `5000`, `0` to disable) |
| `--include-disabled` | Include disabled servers during `--probe` / `--probe-remote` |
| `--json` | Output machine-readable JSON report (never leaks `env` or header values) |
| `--strict` | Exit with code `1` on errors even when `--json` is set |
| `-v, --version` | Show version |
| `-h, --help` | Show this help |

## Library Usage

The package entry point (`index.cjs`) exports the audit and probe functions for programmatic use:

```js
const { auditConfigFile, auditAllClients } = require('mcp-doctor');

// Audit one config file
const report = auditConfigFile('/path/to/mcp.json');
for (const err of report.errors) {
  console.log('ERROR', err.code, err.message);
}
for (const server of report.servers) {
  for (const finding of server.findings) {
    console.log(server.name, finding.severity, finding.code, finding.message);
  }
}

// Audit every known client config on this machine
const reports = auditAllClients();
```

Other exports include `KNOWN_CLIENT_IDS`, `defaultClients`, `redactSecretsInString`, `estimateTokens`, `probeStdioServer`, and `probeRemoteServer`.

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | No errors found (warnings alone do not fail the run) |
| `1` | Errors found (config errors, error-severity findings, or failed probes on enabled servers); invalid CLI options also exit `1` |

With `--json`, the exit code is always `0` unless `--strict` is also set, in which case errors exit `1` as above. This makes `--json --strict` the combination to use in CI when you want both a machine-readable report and a failing build.

## License

MIT — see [`LICENSE`](LICENSE).
