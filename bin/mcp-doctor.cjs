#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { version: PKG_VERSION } = require('../package.json');
const { KNOWN_CLIENT_IDS, auditAllClients, auditConfigFile } = require('../lib/audit.cjs');
const { probeStdioServer, probeRemoteServer } = require('../lib/probe.cjs');

const DEFAULT_TOKEN_BUDGET = 5000;
const VALID_CLIENT_SET = new Set(KNOWN_CLIENT_IDS);

function splitCsvList(value) {
  return String(value || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function parsePositiveInt(raw, flagName) {
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) {
    throw new Error(`Invalid value for ${flagName}: "${raw}" (expected a positive integer)`);
  }
  return n;
}

function parseNonNegativeInt(raw, flagName) {
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`Invalid value for ${flagName}: "${raw}" (expected a non-negative integer)`);
  }
  return n;
}

function parseArgs(argv) {
  const args = {
    json: false,
    strict: false,
    probe: false,
    probeRemote: false,
    timeoutMs: 4000,
    tokenBudget: DEFAULT_TOKEN_BUDGET,
    includeDisabled: false,
    file: null,
    project: null,
    clients: [],
    servers: [],
    help: false,
    version: false
  };

  const readOptionValue = (index, flag, inlineValue) => {
    if (inlineValue !== null) {
      if (!inlineValue) throw new Error(`Missing value for ${flag}`);
      return { value: inlineValue, nextIndex: index };
    }
    if (index + 1 >= argv.length) {
      throw new Error(`Missing value for ${flag}`);
    }
    const nextVal = argv[index + 1];
    if (nextVal.startsWith('--') || nextVal === '-h' || nextVal === '-v') {
      throw new Error(`Missing value for ${flag}`);
    }
    return { value: nextVal, nextIndex: index + 1 };
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    const eqIdx = token.startsWith('--') ? token.indexOf('=') : -1;
    const flag = eqIdx !== -1 ? token.slice(0, eqIdx) : token;
    const inlineValue = eqIdx !== -1 ? token.slice(eqIdx + 1) : null;

    if (flag === '--json' && inlineValue === null) args.json = true;
    else if (flag === '--strict' && inlineValue === null) args.strict = true;
    else if (flag === '--probe' && inlineValue === null) args.probe = true;
    else if (flag === '--probe-remote' && inlineValue === null) args.probeRemote = true;
    else if (flag === '--include-disabled' && inlineValue === null) args.includeDisabled = true;
    else if ((flag === '--help' || flag === '-h') && inlineValue === null) args.help = true;
    else if ((flag === '--version' || flag === '-v') && inlineValue === null) args.version = true;
    else if (flag === '--file') {
      const { value, nextIndex } = readOptionValue(i, flag, inlineValue);
      args.file = path.resolve(value);
      i = nextIndex;
    } else if (flag === '--project') {
      const { value, nextIndex } = readOptionValue(i, flag, inlineValue);
      args.project = path.resolve(value);
      i = nextIndex;
    } else if (flag === '--timeout') {
      const { value, nextIndex } = readOptionValue(i, flag, inlineValue);
      args.timeoutMs = parsePositiveInt(value, '--timeout');
      i = nextIndex;
    } else if (flag === '--token-budget') {
      const { value, nextIndex } = readOptionValue(i, flag, inlineValue);
      args.tokenBudget = parseNonNegativeInt(value, '--token-budget');
      i = nextIndex;
    } else if (flag === '--client') {
      const { value, nextIndex } = readOptionValue(i, flag, inlineValue);
      const parsedClients = splitCsvList(value);
      if (parsedClients.length === 0) throw new Error('Missing client id for --client');
      for (const cid of parsedClients) {
        const normalized = cid.toLowerCase();
        if (!VALID_CLIENT_SET.has(normalized)) {
          throw new Error(`Unknown client "${cid}". Valid clients: ${KNOWN_CLIENT_IDS.join(', ')}`);
        }
        args.clients.push(normalized);
      }
      i = nextIndex;
    } else if (flag === '--server') {
      const { value, nextIndex } = readOptionValue(i, flag, inlineValue);
      const parsedServers = splitCsvList(value);
      if (parsedServers.length === 0) throw new Error('Missing server name for --server');
      args.servers.push(...parsedServers);
      i = nextIndex;
    } else {
      throw new Error(`Unknown or invalid option: ${token}`);
    }
  }
  return args;
}

function printHelp() {
  console.log(
    [
      'Usage: mcp-doctor [options]',
      '',
      'Options:',
      '  --file <path>          Audit a single JSON or TOML MCP config file',
      '  --project <path>       Project directory for probing project-scoped entries (default: cwd)',
      `  --client <id[,id...]>  Filter clients (${KNOWN_CLIENT_IDS.join(', ')})`,
      '  --server <name[,...]>  Filter MCP server entries by name',
      '  --probe                Run live stdio initialize + tools/list handshakes',
      '  --probe-remote         Probe remote http(s) MCP endpoints via Streamable HTTP',
      '  --timeout <ms>         Probe timeout per server in ms (default: 4000)',
      '  --token-budget <n>     Warn on schema bloat above <n> tokens (default: 5000, 0 to disable)',
      '  --include-disabled     Include disabled servers during --probe / --probe-remote',
      '  --json                 Output machine-readable JSON report',
      '  --strict               Exit with code 1 on errors even when --json is set',
      '  -v, --version          Show version',
      '  -h, --help             Show this help'
    ].join('\n')
  );
}

function reportHasErrors(reports) {
  for (const r of reports) {
    if (Array.isArray(r.errors) && r.errors.length > 0) return true;
    for (const srv of r.servers || []) {
      if (srv.disabled) continue;
      if (Array.isArray(srv.findings) && srv.findings.some((f) => f.severity === 'error')) return true;
      if (srv.probe && !srv.probe.skipped && !srv.probe.ok) return true;
    }
  }
  return false;
}

function appendTokenBloatFinding(srv, tokenBudget) {
  if (srv.probe && srv.probe.ok && tokenBudget > 0 && srv.probe.estimatedSchemaTokens > tokenBudget) {
    const topTools = (srv.probe.tools || [])
      .slice(0, 3)
      .map((t) => `${t.name}(~${t.tokens})`)
      .join(', ');
    srv.findings.push({
      severity: 'warn',
      code: 'SCHEMA_TOKEN_BLOAT',
      message: `Schema uses ~${srv.probe.estimatedSchemaTokens} tokens (budget: ${tokenBudget}). Heaviest tools: ${topTools || 'n/a'}.`
    });
  }
}

function normalizeProjectPath(targetPath) {
  const resolved = path.resolve(String(targetPath || ''));
  let canonical = resolved;
  const realpath = typeof fs.realpathSync.native === 'function' ? fs.realpathSync.native : fs.realpathSync;
  try {
    canonical = realpath(resolved);
  } catch {}
  const parsed = path.parse(canonical);
  if (canonical.length > parsed.root.length && canonical.endsWith(path.sep)) {
    canonical = canonical.slice(0, -1);
  }
  return process.platform === 'win32' ? canonical.toLowerCase() : canonical;
}

function isPathWithin(childNorm, parentNorm) {
  if (childNorm === parentNorm) return true;
  const rel = path.relative(parentNorm, childNorm);
  return Boolean(rel) && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

function selectProjectScopePaths(report, targetDir) {
  const targetNorm = normalizeProjectPath(targetDir);
  const candidates = [];
  if (Array.isArray(report && report._projectPaths)) {
    candidates.push(...report._projectPaths);
  }
  for (const srv of (report && report.servers) || []) {
    if (typeof srv.projectPath === 'string') candidates.push(srv.projectPath);
  }
  const matches = [];
  for (const projPath of candidates) {
    if (typeof projPath !== 'string' || !path.isAbsolute(projPath)) continue;
    const norm = normalizeProjectPath(projPath);
    if (isPathWithin(targetNorm, norm)) {
      matches.push(norm);
    }
  }
  if (matches.length === 0) return new Set();
  const maxLen = Math.max(...matches.map((m) => m.length));
  return new Set(matches.filter((m) => m.length === maxLen));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.version) {
    console.log(PKG_VERSION);
    return;
  }
  if (args.help) {
    printHelp();
    return;
  }

  const fileClientId = args.clients.length === 1 ? args.clients[0] : undefined;
  let reports;
  if (args.file) {
    const audited = auditConfigFile(args.file, { clientId: fileClientId });
    const customReport = { id: 'custom', name: 'Custom File', ...audited };
    if (Array.isArray(audited._projectPaths)) {
      Object.defineProperty(customReport, '_projectPaths', {
        value: audited._projectPaths,
        enumerable: false,
        configurable: true
      });
    }
    reports = [customReport];
  } else {
    reports = auditAllClients({ clientIds: args.clients });
  }

  // Resolve the active project scope only when probing, before --server narrows the inventory.
  const selectedByReport =
    args.probe || args.probeRemote
      ? reports.map((r) => selectProjectScopePaths(r, args.project || process.cwd()))
      : null;

  if (args.servers.length > 0) {
    const serverSet = new Set(args.servers.map((s) => s.toLowerCase()));
    reports = reports.map((r) => ({
      ...r,
      servers: r.servers.filter((s) => serverSet.has(s.name.toLowerCase()))
    }));
  }

  if (args.probe || args.probeRemote) {
    for (let i = 0; i < reports.length; i += 1) {
      const report = reports[i];
      const selectedProjectNorms = selectedByReport[i];
      for (const srv of report.servers) {
        if (srv.disabled && !args.includeDisabled) {
          srv.probe = { skipped: true, reason: 'disabled' };
          continue;
        }
        if (srv.projectPath !== undefined) {
          const isSelected =
            typeof srv.projectPath === 'string' &&
            path.isAbsolute(srv.projectPath) &&
            selectedProjectNorms.has(normalizeProjectPath(srv.projectPath));
          if (!isSelected) {
            srv.probe = { skipped: true, reason: 'other-project' };
            continue;
          }
        }
        const targetCmd = srv._probeUrl || srv._probeCommand || srv.command;
        const isRemoteUrl = Boolean(targetCmd && /^(?:https?|wss?):\/\//i.test(targetCmd));
        if (isRemoteUrl) {
          if (args.probeRemote && srv._needsEnv) {
            // Sending unexpanded references would fail, and reading env secrets is the client's job.
            srv.probe = { skipped: true, reason: 'env-reference' };
          } else if (args.probeRemote) {
            srv.probe = await probeRemoteServer({
              url: targetCmd,
              headers: srv._probeHeaders || {},
              timeoutMs: args.timeoutMs
            });
            appendTokenBloatFinding(srv, args.tokenBudget);
          } else {
            srv.probe = { skipped: true, reason: 'remote-http' };
          }
        } else if (srv._probeUrl && !srv._hasCommand) {
          // A "url" value is never executed as a local command.
          srv.probe = { skipped: true, reason: 'unsupported-scheme' };
        } else if (srv.command && args.probe) {
          srv.probe = await probeStdioServer({
            command: srv._probeCommand || srv.command,
            args: srv._probeArgs || srv.args,
            env: srv._probeEnv || {},
            ...(typeof srv.projectPath === 'string' && srv.projectPath ? { cwd: srv.projectPath } : {}),
            timeoutMs: args.timeoutMs
          });
          appendTokenBloatFinding(srv, args.tokenBudget);
        }
      }
    }
  }

  if (args.json) {
    console.log(JSON.stringify(reports, null, 2));
    if (args.strict && reportHasErrors(reports)) process.exitCode = 1;
    return;
  }

  let hasErrors = false;
  for (const r of reports) {
    console.log(`\n[${r.name}] ${r.path} (${r.exists ? 'found' : 'not found'})`);
    for (const err of r.errors) {
      hasErrors = true;
      console.log(`  ERROR [${err.code}]: ${err.message}`);
    }
    for (const srv of r.servers) {
      const tag = srv.disabled ? ' [DISABLED]' : '';
      const scope = srv.projectPath ? ` [${srv.projectPath}]` : '';
      console.log(`  - ${srv.name}${scope}${tag}: ${srv.command}`);
      for (const f of srv.findings) {
        if (f.severity === 'error' && !srv.disabled) hasErrors = true;
        console.log(`    ${f.severity.toUpperCase()} [${f.code}]: ${f.message}`);
      }
      if (srv.probe) {
        if (srv.probe.skipped) {
          console.log(`    PROBE SKIPPED (${srv.probe.reason})`);
        } else if (srv.probe.ok) {
          console.log(
            `    PROBE OK (${srv.probe.latencyMs}ms): ${srv.probe.toolCount} tools, ~${srv.probe.estimatedSchemaTokens} tokens`
          );
        } else {
          if (!srv.disabled) hasErrors = true;
          console.log(`    PROBE FAIL (${srv.probe.latencyMs}ms): ${srv.probe.error}`);
        }
      }
    }
  }
  if (hasErrors) process.exitCode = 1;
}

if (require.main === module) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}

module.exports = { parseArgs };
