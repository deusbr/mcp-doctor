'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const { execFileSync } = require('node:child_process');

const {
  auditConfigFile,
  auditAllClients,
  defaultClients,
  stripJsonc,
  parseTomlValue,
  parseTomlServers,
  redactSecretsInString,
  estimateTokens,
  drainJsonRpcFrames,
  probeStdioServer,
  probeRemoteServer
} = require('../index.cjs');

const CLI_PATH = path.resolve(__dirname, '../bin/mcp-doctor.cjs');

test('defaultClients discovers 7 clients across win32, darwin, and linux', () => {
  const winClients = defaultClients('C:\\Users\\demo', 'C:\\Users\\demo\\AppData\\Roaming', 'win32');
  assert.equal(winClients.length, 7);
  assert.ok(winClients.some((c) => c.id === 'gemini-cli'));
  assert.ok(winClients.some((c) => c.id === 'antigravity'));
  assert.ok(winClients.some((c) => c.id === 'vscode' && c.path.includes('Code')));

  const macClients = defaultClients('/Users/demo', null, 'darwin');
  assert.ok(macClients.find((c) => c.id === 'claude-desktop').path.includes('Library'));
  assert.ok(macClients.find((c) => c.id === 'vscode').path.includes('Library'));

  const linuxClients = defaultClients('/home/demo', null, 'linux');
  assert.ok(linuxClients.find((c) => c.id === 'vscode').path.includes('.config'));
});

test('auditConfigFile flags Windows npx wrapper, missing paths, insecure HTTP, and expanded secrets without leaking env', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-test-'));
  try {
    const cfg = path.join(dir, 'mcp.json');
    const secretVal = 'sk-ant-' + 'testdummy1234567890abcd';
    fs.writeFileSync(
      cfg,
      JSON.stringify({
        mcpServers: {
          badNpx: {
            command: 'npx',
            args: ['-y', '@example/server'],
            env: {
              ANTHROPIC_API_KEY: secretVal,
              HF_TOKEN: 'hf_' + 'testtoken1234567890abcdef'
            }
          },
          missingBin: {
            command: path.join(dir, 'does-not-exist.exe'),
            args: []
          },
          remoteHttp: {
            serverUrl: 'http://mcp.example.com/sse'
          },
          localHttp: {
            httpUrl: 'http://127.0.0.1:8080/mcp'
          }
        },
        servers: {
          vscodeSrv: {
            command: 'node',
            args: [],
            disabled: true
          }
        }
      })
    );

    const report = auditConfigFile(cfg, { platform: 'win32' });
    assert.equal(report.exists, true);
    assert.equal(report.servers.length, 5);

    const badNpx = report.servers.find((s) => s.name === 'badNpx');
    assert.ok(badNpx.findings.some((f) => f.code === 'WIN_CMD_WRAPPER'));
    assert.equal(badNpx.findings.filter((f) => f.code === 'HARDCODED_SECRET').length, 2);
    assert.equal(badNpx._probeEnv.ANTHROPIC_API_KEY, secretVal);
    assert.equal(JSON.stringify(report).includes(secretVal), false);

    const missingBin = report.servers.find((s) => s.name === 'missingBin');
    assert.ok(missingBin.findings.some((f) => f.code === 'COMMAND_NOT_FOUND'));

    const remoteHttp = report.servers.find((s) => s.name === 'remoteHttp');
    assert.ok(remoteHttp.findings.some((f) => f.code === 'INSECURE_HTTP_URL'));

    const localHttp = report.servers.find((s) => s.name === 'localHttp');
    assert.equal(localHttp.findings.length, 0);

    const vscodeSrv = report.servers.find((s) => s.name === 'vscodeSrv');
    assert.equal(vscodeSrv.disabled, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('parseTomlServers parses Codex MCP sections, inline env tables, enabled=false, and comments', () => {
  const toml = [
    '[mcp_servers.lume]',
    'command = "node" # keep comment outside string',
    'args = ["server.cjs"]',
    'enabled = false',
    'env = { LUME_MODE = "readonly", TAG = "a#b" }',
    '',
    '[mcp_servers.remote]',
    'url = "https://mcp.example.com"',
    '[mcp_servers.remote.http_headers]',
    'Accept = "application/json"',
    ''
  ].join('\n');

  const parsed = parseTomlServers(toml);
  assert.equal(parsed.lume.command, 'node');
  assert.deepEqual(parsed.lume.args, ['server.cjs']);
  assert.equal(parsed.lume.enabled, false);
  assert.equal(parsed.lume.env.LUME_MODE, 'readonly');
  assert.equal(parsed.lume.env.TAG, 'a#b');
  assert.equal(parsed.remote.http_headers.Accept, 'application/json');
});

test('drainJsonRpcFrames decodes both NDJSON and Content-Length framed messages', () => {
  const frame1 = JSON.stringify({ jsonrpc: '2.0', id: 1, result: { ok: true } });
  const frame2 = JSON.stringify({ jsonrpc: '2.0', id: 2, result: { tools: [] } });
  const buf = Buffer.from(`Content-Length: ${Buffer.byteLength(frame1)}\r\n\r\n${frame1}\n${frame2}\n`, 'utf8');

  const { messages, rest } = drainJsonRpcFrames(buf);
  assert.equal(messages.length, 2);
  assert.equal(messages[0].id, 1);
  assert.equal(messages[1].id, 2);
  assert.equal(rest.length, 0);
});

test('probeStdioServer forwards env and handles Content-Length framed stdio servers', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-probe-'));
  try {
    const mockServer = path.join(dir, 'mock-mcp.cjs');
    fs.writeFileSync(
      mockServer,
      [
        "const readline = require('node:readline');",
        "const send = (obj) => { const body = JSON.stringify(obj); process.stdout.write(`Content-Length: ${Buffer.byteLength(body)}\\r\\n\\r\\n${body}`); };",
        'const rl = readline.createInterface({ input: process.stdin });',
        "rl.on('line', (line) => {",
        '  const msg = JSON.parse(line);',
        "  if (msg.method === 'initialize') {",
        "    send({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', serverInfo: { name: 'mock-cl', version: '1.0.0' }, capabilities: { tools: {} } } });",
        "  } else if (msg.method === 'tools/list') {",
        "    send({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: process.env.MCP_TEST_TOOL || 'missing', description: 'Pong test tool', inputSchema: { type: 'object', properties: {} } }] } });",
        '  }',
        '});'
      ].join('\n')
    );

    const res = await probeStdioServer({
      command: process.execPath,
      args: [mockServer],
      env: { MCP_TEST_TOOL: 'env-propagated' },
      timeoutMs: 3000
    });
    assert.equal(res.ok, true);
    assert.equal(res.toolCount, 1);
    assert.equal(res.tools[0].name, 'env-propagated');
    assert.equal(res.serverInfo.name, 'mock-cl');
    assert.ok(res.estimatedSchemaTokens > 0);
    assert.ok(estimateTokens({ a: 1 }) > 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI supports --server filtering, skips disabled servers, and flags SCHEMA_TOKEN_BLOAT', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-cli-'));
  try {
    const mockServer = path.join(dir, 'heavy-mcp.cjs');
    fs.writeFileSync(
      mockServer,
      [
        "const readline = require('node:readline');",
        'const rl = readline.createInterface({ input: process.stdin });',
        "rl.on('line', (line) => {",
        '  const msg = JSON.parse(line);',
        "  if (msg.method === 'initialize') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', serverInfo: { name: 'heavy', version: '1.0.0' }, capabilities: { tools: {} } } }) + '\\n');",
        "  } else if (msg.method === 'tools/list') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'giant_tool', description: 'x'.repeat(400), inputSchema: { type: 'object', properties: {} } }] } }) + '\\n');",
        '  }',
        '});'
      ].join('\n')
    );

    const cfg = path.join(dir, 'config.json');
    const cliSecret = 'sk-' + 'testsecretvalue1234567890';
    fs.writeFileSync(
      cfg,
      JSON.stringify({
        mcpServers: {
          heavy: {
            command: process.execPath,
            args: [mockServer],
            env: { SUPER_SECRET: cliSecret }
          },
          brokenDisabled: {
            command: path.join(dir, 'missing.exe'),
            disabled: true
          }
        }
      })
    );

    const out = execFileSync(
      process.execPath,
      [CLI_PATH, '--file', cfg, '--probe', '--token-budget', '50', '--json'],
      { encoding: 'utf8' }
    );
    assert.equal(out.includes(cliSecret), false);

    const [report] = JSON.parse(out);
    const heavy = report.servers.find((s) => s.name === 'heavy');
    assert.equal(heavy.probe.ok, true);
    assert.ok(heavy.findings.some((f) => f.code === 'SCHEMA_TOKEN_BLOAT'));

    const disabledSrv = report.servers.find((s) => s.name === 'brokenDisabled');
    assert.equal(disabledSrv.probe.skipped, true);

    const filteredOut = execFileSync(
      process.execPath,
      [CLI_PATH, '--file', cfg, '--server', 'heavy', '--json'],
      { encoding: 'utf8' }
    );
    const [filteredReport] = JSON.parse(filteredOut);
    assert.equal(filteredReport.servers.length, 1);
    assert.equal(filteredReport.servers[0].name, 'heavy');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('auditConfigFile parses UTF-8 BOM and JSONC comments/trailing commas without corrupting URLs', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-jsonc-'));
  try {
    const cfg = path.join(dir, 'mcp.json');
    const jsonc = [
      '\uFEFF{',
      '  // VS Code style servers config',
      '  "servers": {',
      '    "remote": {',
      '      /* keep URL slashes intact */',
      '      "url": "https://mcp.example.com/*v1*/sse",',
      '    },',
      '  },',
      '}'
    ].join('\n');
    fs.writeFileSync(cfg, jsonc, 'utf8');

    const cleaned = stripJsonc(jsonc);
    assert.ok(cleaned.includes('https://mcp.example.com/*v1*/sse'));

    const report = auditConfigFile(cfg, { platform: 'linux' });
    assert.equal(report.errors.length, 0);
    assert.equal(report.servers.length, 1);
    assert.equal(report.servers[0].command, 'https://mcp.example.com/*v1*/sse');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('parseTomlServers handles header comments, multiline single-quoted arrays, trailing commas, and dotted keys', () => {
  const toml = [
    '[mcp_servers.multi] # enabled server',
    'command = "node"',
    'args = [ # multiline array',
    "  '-y',",
    "  '@example/server',",
    '] # end args',
    'env.API_KEY = "sk-ant-' + 'testdummy1234567890abcd"',
    '__proto__.polluted = "bad"',
    '',
    '[mcp_servers.remote.headers]',
    'Authorization = "Bearer ' + 'opaqueSecretTokenValue123456"',
    ''
  ].join('\n');

  const parsed = parseTomlServers(toml);
  assert.equal(({}).polluted, undefined);
  assert.equal(parsed.multi.command, 'node');
  assert.deepEqual(parsed.multi.args, ['-y', '@example/server']);
  assert.equal(parsed.multi.env.API_KEY, 'sk-ant-' + 'testdummy1234567890abcd');
  assert.ok(parsed.remote.headers.Authorization.startsWith('Bearer '));
});

test('auditConfigFile flags Windows .cmd/bunx wrappers and secrets in headers, args, and URLs without leaking values', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-secrets-'));
  try {
    const cfg = path.join(dir, 'mcp.json');
    const bearerSecret = 'opaqueHeaderSecretValue9876543210';
    const argSecret = 'gho_' + 'argsecrettoken1234567890';
    const urlPass = 'superUrlPassword123';
    fs.writeFileSync(
      cfg,
      JSON.stringify({
        mcpServers: {
          cmdShim: {
            command: 'C:\\tools\\npx.cmd',
            args: [`--token=${argSecret}`]
          },
          bunxSrv: {
            command: 'bunx',
            args: []
          },
          remoteBearer: {
            url: `https://user:${urlPass}@mcp.example.com/sse`,
            headers: {
              Authorization: `Bearer ${bearerSecret}`
            }
          },
          safePlaceholder: {
            url: 'https://mcp.example.com/sse',
            headers: {
              Authorization: 'Bearer ${MCP_TOKEN}'
            }
          }
        }
      })
    );

    const report = auditConfigFile(cfg, { platform: 'win32' });
    const serialized = JSON.stringify(report);
    assert.equal(serialized.includes(bearerSecret), false);
    assert.equal(serialized.includes(argSecret), false);
    assert.equal(serialized.includes(urlPass), false);

    const cmdShim = report.servers.find((s) => s.name === 'cmdShim');
    assert.ok(cmdShim.findings.some((f) => f.code === 'WIN_CMD_WRAPPER'));
    assert.ok(cmdShim.findings.some((f) => f.code === 'HARDCODED_SECRET'));

    const bunxSrv = report.servers.find((s) => s.name === 'bunxSrv');
    assert.ok(bunxSrv.findings.some((f) => f.code === 'WIN_CMD_WRAPPER'));

    const remoteBearer = report.servers.find((s) => s.name === 'remoteBearer');
    assert.equal(remoteBearer.findings.filter((f) => f.code === 'HARDCODED_SECRET').length, 2);

    const safePlaceholder = report.servers.find((s) => s.name === 'safePlaceholder');
    assert.equal(safePlaceholder.findings.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('probeStdioServer handles resource-only servers without tools capability', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-notools-'));
  try {
    const mockServer = path.join(dir, 'resources-only.cjs');
    fs.writeFileSync(
      mockServer,
      [
        "const readline = require('node:readline');",
        'const rl = readline.createInterface({ input: process.stdin });',
        "rl.on('line', (line) => {",
        '  const msg = JSON.parse(line);',
        "  if (msg.method === 'initialize') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', serverInfo: { name: 'res-only', version: '1.0.0' }, capabilities: { resources: {} } } }) + '\\n');",
        "  } else if (msg.method === 'tools/list') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } }) + '\\n');",
        '  }',
        '});'
      ].join('\n')
    );

    const res = await probeStdioServer({ command: process.execPath, args: [mockServer], timeoutMs: 3000 });
    assert.equal(res.ok, true);
    assert.equal(res.toolCount, 0);
    assert.equal(res.estimatedSchemaTokens, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI --strict exits with 1 in --json mode when an active server has errors', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-strict-'));
  try {
    const cfg = path.join(dir, 'bad.json');
    fs.writeFileSync(
      cfg,
      JSON.stringify({
        mcpServers: {
          broken: { command: path.join(dir, 'does-not-exist.exe'), args: [] }
        }
      })
    );

    const nonStrict = execFileSync(process.execPath, [CLI_PATH, '--file', cfg, '--json'], { encoding: 'utf8' });
    assert.equal(JSON.parse(nonStrict)[0].servers[0].findings[0].code, 'COMMAND_NOT_FOUND');

    assert.throws(
      () => execFileSync(process.execPath, [CLI_PATH, '--file', cfg, '--json', '--strict'], { encoding: 'utf8' }),
      (err) => err.status === 1
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('parseTomlServers and auditConfigFile block prototype pollution via __proto__/Object.prototype keys', () => {
  const toml = [
    '[mcp_servers.__proto__]',
    'command = "bad"',
    '[mcp_servers."__proto__".env]',
    'LEAK = "nope"',
    '[mcp_servers.constructor]',
    'command = "bad"',
    '[mcp_servers.toString]',
    'command = "node"',
    'args = ["srv.cjs"]',
    ''
  ].join('\n');

  const parsed = parseTomlServers(toml);
  assert.equal(({}).command, undefined);
  assert.equal(({}).env, undefined);
  assert.equal(Object.hasOwn(parsed, '__proto__'), false);
  assert.equal(Object.hasOwn(parsed, 'constructor'), false);
  assert.equal(parsed.toString.command, 'node');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-proto-'));
  try {
    const cfg = path.join(dir, 'proto.json');
    fs.writeFileSync(
      cfg,
      '{"mcpServers":{"__proto__":{"command":"bad"},"ok":{"command":"node","args":[]}}}'
    );
    const report = auditConfigFile(cfg, { platform: 'linux' });
    assert.equal(({}).command, undefined);
    assert.equal(report.servers.length, 1);
    assert.equal(report.servers[0].name, 'ok');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('auditConfigFile detects and redacts Bearer tokens in args without breaking _probeArgs or placeholders', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-arg-bearer-'));
  try {
    const cfg = path.join(dir, 'mcp.json');
    const bearerArgSecret = 'abcdefghijklmnopqrstuvwxyz0123';
    const inlineBearerSecret = 'zyxwvutsrqponmlkjihgfedcba9876';
    fs.writeFileSync(
      cfg,
      JSON.stringify({
        mcpServers: {
          argBearer: {
            command: 'node',
            args: [
              `Bearer ${bearerArgSecret}`,
              `--header=Authorization: Bearer ${inlineBearerSecret}`,
              '--header=Authorization: Bearer ${SAFE_VAR}'
            ]
          }
        }
      })
    );

    const report = auditConfigFile(cfg, { platform: 'linux' });
    const serialized = JSON.stringify(report);
    assert.equal(serialized.includes(bearerArgSecret), false);
    assert.equal(serialized.includes(inlineBearerSecret), false);
    assert.ok(serialized.includes('Bearer [REDACTED]'));
    assert.ok(serialized.includes('Bearer ${SAFE_VAR}'));

    const srv = report.servers[0];
    assert.equal(srv.findings.filter((f) => f.code === 'HARDCODED_SECRET').length, 2);
    assert.equal(srv._probeArgs[0], `Bearer ${bearerArgSecret}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('parseTomlServers handles TOML 1.0 multiline strings, array tables, spaced dotted headers, and subtables safely', () => {
  const toml = [
    'developer_instructions = """',
    '[mcp_servers.fake_inside_string]',
    'command = "bad"',
    '"""',
    '',
    '[[projects]]',
    'path = "/tmp/demo"',
    '',
    '[ mcp_servers . "my.srv" ]',
    'command = "node"',
    'args = ["srv.cjs"]',
    '',
    '[ mcp_servers . "my.srv" . env ]',
    'MODE = "strict"',
    '',
    '[mcp_servers.demo]',
    'command = "node"',
    '[mcp_servers.demo.tools]',
    'enabled = ["read"]',
    ''
  ].join('\n');

  const parsed = parseTomlServers(toml);
  assert.equal(Object.hasOwn(parsed, 'fake_inside_string'), false);
  assert.equal(Object.hasOwn(parsed, 'demo.tools'), false);
  assert.equal(parsed['my.srv'].command, 'node');
  assert.equal(parsed['my.srv'].env.MODE, 'strict');
  assert.deepEqual(parsed.demo.tools.enabled, ['read']);
  assert.equal(parseTomlValue('{ A = "1", __proto__ = "x" }').A, '1');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-toml-err-'));
  try {
    const badToml = path.join(dir, 'config.toml');
    fs.writeFileSync(badToml, '[mcp_servers.broken\ncommand = "node"\n');
    const report = auditConfigFile(badToml, { platform: 'linux' });
    assert.equal(report.errors[0].code, 'TOML_PARSE_ERROR');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('auditConfigFile detects expanded secrets, DB URLs, ws://, and relative paths while keeping placeholders clean', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-expanded-'));
  try {
    const cfg = path.join(dir, 'mcp.json');
    const dbPass = 'RealProdPass99!';
    const openRouterKey = 'sk-or-v1-' + 'abcdef1234567890abcdef12';
    const stripeKey = 'sk_live_' + '1234567890abcdef1234';
    const jwtSecret = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

    fs.writeFileSync(
      cfg,
      JSON.stringify({
        mcpServers: {
          dbArgs: {
            command: './bin/server.cjs',
            args: [`postgres://appadmin:${dbPass}@db.prod.internal:5432/app`],
            env: {
              OR_KEY: openRouterKey,
              STRIPE_KEY: stripeKey,
              JWT_TOKEN: jwtSecret
            }
          },
          wsSrv: {
            url: 'ws://mcp.example.com/ws'
          },
          safeDocDb: {
            command: 'node',
            args: [
              'postgres://postgres:password@localhost:5432/dev',
              'https://user:${MCP_PASS}@mcp.example.com/sse'
            ]
          },
          safePlaceholderUrl: {
            url: 'https://user:${MCP_PASS}@mcp.example.com/sse'
          }
        }
      })
    );

    const report = auditConfigFile(cfg, { platform: 'linux' });
    const serialized = JSON.stringify(report);
    assert.equal(serialized.includes(dbPass), false);
    assert.equal(serialized.includes(openRouterKey), false);
    assert.equal(serialized.includes(stripeKey), false);
    assert.equal(serialized.includes(jwtSecret), false);
    assert.ok(redactSecretsInString(`postgres://appadmin:${dbPass}@db.prod.internal:5432/app`).includes('[REDACTED]'));

    const dbArgs = report.servers.find((s) => s.name === 'dbArgs');
    assert.ok(dbArgs.findings.some((f) => f.code === 'RELATIVE_COMMAND_PATH'));
    assert.equal(dbArgs.findings.filter((f) => f.code === 'HARDCODED_SECRET').length, 4);
    assert.equal(dbArgs._probeArgs[0], `postgres://appadmin:${dbPass}@db.prod.internal:5432/app`);

    const wsSrv = report.servers.find((s) => s.name === 'wsSrv');
    assert.ok(wsSrv.findings.some((f) => f.code === 'INSECURE_WS_URL'));

    const safeDocDb = report.servers.find((s) => s.name === 'safeDocDb');
    assert.equal(safeDocDb.findings.length, 0);

    const safePlaceholderUrl = report.servers.find((s) => s.name === 'safePlaceholderUrl');
    assert.equal(safePlaceholderUrl.findings.length, 0);
    assert.ok(safePlaceholderUrl.command.includes('${MCP_PASS}') || safePlaceholderUrl.command.includes('%24%7BMCP_PASS%7D'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('probeStdioServer automatically mirrors Content-Length framing on stdin when server responds with Content-Length', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-cl-bidir-'));
  try {
    const strictServer = path.join(dir, 'strict-cl-mcp.cjs');
    fs.writeFileSync(
      strictServer,
      [
        "let buf = Buffer.alloc(0);",
        "let gotInit = false;",
        "const send = (obj) => { const b = JSON.stringify(obj); process.stdout.write(`Content-Length: ${Buffer.byteLength(b)}\\r\\n\\r\\n${b}`); };",
        "process.stdin.on('data', (chunk) => {",
        "  buf = Buffer.concat([buf, chunk]);",
        "  while (buf.length > 0) {",
        "    if (!gotInit && buf[0] === 123) {",
        "      const nl = buf.indexOf(10); if (nl === -1) break;",
        "      const msg = JSON.parse(buf.subarray(0, nl).toString('utf8'));",
        "      buf = buf.subarray(nl + 1);",
        "      gotInit = true;",
        "      send({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', serverInfo: { name: 'strict-cl', version: '1.0.0' }, capabilities: { tools: {} } } });",
        "      continue;",
        "    }",
        "    const sep = buf.indexOf('\\r\\n\\r\\n'); if (sep === -1) break;",
        "    const hdr = buf.subarray(0, sep).toString('ascii');",
        "    const m = hdr.match(/Content-Length:\\s*(\\d+)/i);",
        "    if (!m) process.exit(2);",
        "    const len = Number(m[1]);",
        "    if (buf.length < sep + 4 + len) break;",
        "    const msg = JSON.parse(buf.subarray(sep + 4, sep + 4 + len).toString('utf8'));",
        "    buf = buf.subarray(sep + 4 + len);",
        "    if (msg.method === 'tools/list') {",
        "      send({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'cl_ok', description: 'Content-Length bidirectional', inputSchema: { type: 'object', properties: {} } }] } });",
        "    }",
        "  }",
        "});"
      ].join('\n')
    );

    const res = await probeStdioServer({ command: process.execPath, args: [strictServer], timeoutMs: 3000 });
    assert.equal(res.ok, true);
    assert.equal(res.serverInfo.name, 'strict-cl');
    assert.equal(res.tools[0].name, 'cl_ok');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

const execFileAsync = require('node:util').promisify(require('node:child_process').execFile);

test('probeRemoteServer and CLI --probe-remote support Streamable HTTP JSON/SSE and keep --probe local-only', async () => {
  const secretToken = 'remoteBearerSecretToken1234567890';
  let sawSession = false;

  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      if (req.headers.authorization !== `Bearer ${secretToken}`) {
        res.writeHead(401, { 'content-type': 'text/plain' });
        res.end(`Unauthorized token ${secretToken}`);
        return;
      }
      const msg = JSON.parse(body || '{}');
      if (msg.method === 'initialize') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'mcp-session-id': 'sess-42'
        });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: msg.id,
          result: { protocolVersion: '2025-03-26', serverInfo: { name: 'remote-http-mcp', version: '1.0.0' }, capabilities: { tools: {} } }
        }));
      } else if (msg.method === 'notifications/initialized') {
        sawSession = req.headers['mcp-session-id'] === 'sess-42';
        res.writeHead(202);
        res.end();
      } else if (msg.method === 'tools/list') {
        sawSession = sawSession && req.headers['mcp-session-id'] === 'sess-42';
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        const payload = JSON.stringify({
          jsonrpc: '2.0',
          id: msg.id,
          result: { tools: [{ name: 'remote_heavy_tool', description: 'y'.repeat(240), inputSchema: { type: 'object', properties: {} } }] }
        });
        res.end(`event: message\ndata: ${payload}\n\n`);
      }
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const url = `http://127.0.0.1:${addr.port}/mcp`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-remote-'));

  try {
    const directRes = await probeRemoteServer({
      url,
      headers: { Authorization: `Bearer ${secretToken}` },
      timeoutMs: 3000
    });
    assert.equal(directRes.ok, true);
    assert.equal(directRes.transport, 'http');
    assert.equal(directRes.toolCount, 1);
    assert.equal(directRes.tools[0].name, 'remote_heavy_tool');
    assert.equal(sawSession, true);

    const unauthorized = await probeRemoteServer({ url, headers: { Authorization: 'Bearer wrong' }, timeoutMs: 3000 });
    assert.equal(unauthorized.ok, false);
    assert.equal(unauthorized.error.includes(secretToken), false);

    const cfg = path.join(dir, 'remote.json');
    fs.writeFileSync(
      cfg,
      JSON.stringify({
        mcpServers: {
          remoteApi: {
            url,
            headers: { Authorization: `Bearer ${secretToken}` }
          }
        }
      })
    );

    const { stdout: localOnlyOut } = await execFileAsync(
      process.execPath,
      [CLI_PATH, '--file', cfg, '--probe', '--json'],
      { encoding: 'utf8' }
    );
    const [localOnlyReport] = JSON.parse(localOnlyOut);
    assert.deepEqual(localOnlyReport.servers[0].probe, { skipped: true, reason: 'remote-http' });

    const { stdout: remoteOut } = await execFileAsync(
      process.execPath,
      [CLI_PATH, '--file', cfg, '--probe-remote', '--token-budget=20', '--json'],
      { encoding: 'utf8' }
    );
    assert.equal(remoteOut.includes(secretToken), false);
    const [remoteReport] = JSON.parse(remoteOut);
    assert.equal(remoteReport.servers[0].probe.ok, true);
    assert.ok(remoteReport.servers[0].findings.some((f) => f.code === 'SCHEMA_TOKEN_BLOAT'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    await new Promise((resolve) => server.close(resolve));
  }
});

test('CLI rejects invalid flags, missing flag values, bad budgets, and unknown client IDs', () => {
  for (const badArgs of [
    ['--file'],
    ['--client', 'not-a-real-client'],
    ['--timeout', '0'],
    ['--token-budget', '-1'],
    ['--unknown-flag']
  ]) {
    assert.throws(
      () => execFileSync(process.execPath, [CLI_PATH, ...badArgs], { encoding: 'utf8', stdio: 'pipe' }),
      (err) => err.status === 1
    );
  }
});

test('probeRemoteServer refuses redirects, rejects non-MCP replies, and returns from open SSE streams', async () => {
  let redirectedHits = 0;
  const target = http.createServer((req, res) => {
    redirectedHits += 1;
    res.end('{}');
  });
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const msg = JSON.parse(body || '{}');
      if (req.url === '/redirect') {
        res.writeHead(307, { location: `http://127.0.0.1:${target.address().port}/mcp` });
        res.end();
      } else if (req.url === '/not-mcp') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"status":"ok"}');
      } else if (msg.id === undefined) {
        res.writeHead(202);
        res.end();
      } else {
        const result = msg.method === 'initialize'
          ? { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'open-sse', version: '1' } }
          : { tools: req.headers['mcp-protocol-version'] === '2025-06-18' ? [{ name: 'versioned' }] : [] };
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        // Stream intentionally left open.
        res.write(`data: ${JSON.stringify({ jsonrpc: '2.0', id: msg.id, result })}\n\n`);
      }
    });
  });
  await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const redirected = await probeRemoteServer({ url: `${base}/redirect`, headers: { 'x-api-key': 'customSecretValue123456' }, timeoutMs: 3000 });
    assert.equal(redirected.ok, false);
    assert.match(redirected.error, /redirect not followed/);
    assert.equal(redirectedHits, 0);

    const notMcp = await probeRemoteServer({ url: `${base}/not-mcp`, timeoutMs: 3000 });
    assert.equal(notMcp.ok, false);

    const openStream = await probeRemoteServer({ url: `${base}/mcp`, timeoutMs: 3000 });
    assert.equal(openStream.ok, true);
    assert.equal(openStream.tools[0].name, 'versioned');
  } finally {
    server.closeAllConnections();
    target.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => target.close(resolve));
  }
});

const CANARY = 'CANARY-not-a-real-secret-9f3a7c';

async function withTempDir(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir, (name, content) => {
      const file = path.join(dir, name);
      fs.writeFileSync(file, content);
      return file;
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function withHttpServer(handler, fn) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    return await fn(server.address().port);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

test('config parse errors report a position without quoting file content', () =>
  withTempDir('mcp-doctor-parse-', (dir, write) => {
    const cases = [
      write('invalid.toml', `[mcp_servers.demo.env]\nTOKEN = "${CANARY}"\nX = \n`),
      write('dupkey.toml', `[mcp_servers.demo.env]\nTOKEN = "${CANARY}"\nTOKEN = "x"\n`),
      write('bare.json', `{"mcpServers":{"d":{"env":{"K": ${CANARY}}}}}`),
      write('unterminated.json', `{\n  "mcpServers": {"d": {"env": {"K": "${CANARY}`)
    ];
    for (const file of cases) {
      const report = auditConfigFile(file);
      assert.equal(report.errors.length, 1);
      assert.match(report.errors[0].code, /^(?:TOML|JSON)_PARSE_ERROR$/);
      assert.equal(JSON.stringify(report).includes('CANARY'), false);
    }
    assert.match(auditConfigFile(cases[0]).errors[0].message, /\(line 3, column \d+\)$/);
  }));

test('remote probe never reports server-supplied error text', async () => {
  const echo = (req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const dump = `${req.url} ${req.headers.authorization || ''}`;
      if (req.url.startsWith('/rpc')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -32000, message: dump } }));
      } else if (req.url.startsWith('/garbage')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(CANARY);
      } else {
        res.writeHead(500, { 'content-type': 'text/plain' });
        res.end(dump);
      }
    });
  };
  await withHttpServer(echo, async (port) => {
    const urls = [
      `http://svc:${CANARY}@127.0.0.1:${port}/mcp`,
      `http://127.0.0.1:${port}/mcp?api_key=${CANARY}`,
      `http://127.0.0.1:${port}/rpc?api_key=${CANARY}`,
      `http://127.0.0.1:${port}/garbage`
    ];
    const basic = Buffer.from(`svc:${CANARY}`).toString('base64');
    for (const url of urls) {
      const res = await probeRemoteServer({ url, timeoutMs: 3000 });
      assert.equal(res.ok, false);
      assert.equal(res.error.includes('CANARY'), false);
      assert.equal(res.error.includes(basic), false);
    }
    const rpc = await probeRemoteServer({ url: urls[2], timeoutMs: 3000 });
    assert.equal(rpc.error, 'JSON-RPC initialize error (code -32000)');
  });
});

test('CLI skips env references, never executes "url" values, and reports env references as non-errors', async () => {
  await withHttpServer((req, res) => res.writeHead(401).end(), async (port) => {
    await withTempDir('mcp-doctor-refs-', async (dir, write) => {
      const url = `http://127.0.0.1:${port}/mcp`;
      const marker = path.join(dir, 'ran.txt');
      const toml = write('codex.toml', `[mcp_servers.a]\nurl="${url}"\nbearer_token_env_var="SOME_TOKEN"\n`);
      const json = write('refs.json', JSON.stringify({
        mcpServers: {
          header: { url, headers: { Authorization: 'Bearer ${SOME_TOKEN}' } }
        }
      }));
      // File paths in "url" are an INVALID_URL error on POSIX (not on Windows drive paths), so no --strict here.
      const paths = write('paths.json', JSON.stringify({
        mcpServers: {
          exe: { url: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(marker)},'x')`] },
          posix: { url: '/usr/bin/env' }
        }
      }));
      for (const [file, extra] of [[toml, ['--strict']], [json, ['--strict']], [paths, []]]) {
        const { stdout } = await execFileAsync(process.execPath, [CLI_PATH, '--file', file, '--probe', '--probe-remote', '--json', ...extra], { encoding: 'utf8' });
        const probes = JSON.parse(stdout)[0].servers.map((s) => s.probe);
        assert.ok(probes.every((p) => p.skipped));
      }
      assert.equal(fs.existsSync(marker), false);
    });
  });
});

test('URL tokens, command secrets and literal bearer_token are flagged and redacted', () =>
  withTempDir('mcp-doctor-b3-', (dir, write) => {
    const key = 'sk-' + 'a'.repeat(30);
    const file = write('b3.json', JSON.stringify({
      mcpServers: {
        query: { url: `https://mcp.acme.io/mcp?api_key=${CANARY}` },
        userToken: { url: `https://${CANARY}@mcp.acme.io/mcp` },
        bearer: { url: 'https://mcp.acme.io/mcp', bearer_token: CANARY },
        command: { command: `npx pkg --key ${key}` },
        vscode: { command: 'node', env: { DB: 'postgresql:' + '//${env:PGUSER}:${env:PGPASSWORD}@db.internal/app' } },
        input: { url: 'https://${input:user}:${input:pass}@mcp.acme.io/mcp' },
        shell: { command: 'node', env: { A: 'postgres:' + '//app:$env:DBPASS@db.internal/app', B: 'postgres:' + '//${U:-app}:${P}@db.internal/app' } }
      }
    }));
    const report = auditConfigFile(file, { platform: 'linux' });
    const secretCount = (name) => report.servers.find((s) => s.name === name).findings.filter((f) => f.code === 'HARDCODED_SECRET').length;
    for (const name of ['query', 'userToken', 'bearer', 'command']) assert.ok(secretCount(name) >= 1, name);
    for (const name of ['vscode', 'input', 'shell']) assert.equal(secretCount(name), 0, name);
    const serialized = JSON.stringify(report);
    assert.equal(serialized.includes('CANARY'), false);
    assert.equal(serialized.includes(key), false);
  }));

test('stdio probe redacts echoed env values and survives spawn errors', () =>
  withTempDir('mcp-doctor-env-', async (dir, write) => {
    const echo = write('echo.cjs', 'console.error("failed with " + process.env.API_KEY); process.exit(1);');
    const leaked = await probeStdioServer({ command: process.execPath, args: [echo], env: { API_KEY: CANARY }, timeoutMs: 3000 });
    assert.equal(leaked.ok, false);
    assert.equal(leaked.stderr, 'failed with [REDACTED]');

    const invalid = await probeStdioServer({ command: process.execPath, args: ['-v'], env: { API_KEY: `${CANARY}\u0000` }, timeoutMs: 3000 });
    assert.equal(invalid.ok, false);
    assert.equal(JSON.stringify(invalid).includes('CANARY'), false);

    if (process.platform === 'win32') {
      const shim = write('shim.cmd', '@echo off\r\n');
      const res = await probeStdioServer({ command: shim, timeoutMs: 3000 });
      assert.equal(res.ok, false);
      assert.match(res.error, /cmd/);
    }
  }));

test('stdio probe caps unframed output and kills wrapper process trees', () =>
  withTempDir('mcp-doctor-tree-', async (dir, write) => {
    const flood = write('flood.cjs', "const c='x'.repeat(65536); (function p(){ while (process.stdout.write(c)) {} process.stdout.once('drain', p); })();");
    const flooded = await probeStdioServer({ command: process.execPath, args: [flood], timeoutMs: 8000 });
    assert.equal(flooded.ok, false);
    assert.match(flooded.error, /before finishing the handshake/);

    const pidFile = path.join(dir, 'grandchild.pid');
    const child = write('hang.cjs', `require('fs').writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setTimeout(() => {}, 30000);`);
    const wrapper = write('wrap.cjs', `require('child_process').spawn(process.execPath, [${JSON.stringify(child)}], { stdio: 'inherit' }); setTimeout(() => {}, 30000);`);
    const res = await probeStdioServer({ command: process.execPath, args: [wrapper], timeoutMs: 2500 });
    assert.equal(res.ok, false);
    const pid = Number(fs.readFileSync(pidFile, 'utf8'));
    const alive = () => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    };
    for (let i = 0; i < 40 && alive(); i += 1) await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(alive(), false);
  }));

test('remote probe honours the timeout during an SSE event flood', async () => {
  const flood = (req, res) => {
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    const events = 'data: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n'.repeat(20);
    const tick = () => {
      if (!res.destroyed) res.write(events, () => setImmediate(tick));
    };
    tick();
  };
  await withHttpServer(flood, async (port) => {
    const startedAt = Date.now();
    const res = await probeRemoteServer({ url: `http://127.0.0.1:${port}/`, timeoutMs: 1000 });
    assert.equal(res.ok, false);
    assert.ok(Date.now() - startedAt < 4000);
  });
});

test('stdio probe stops a server that floods stdout with complete lines', () =>
  withTempDir('mcp-doctor-lines-', async (dir, write) => {
    for (const line of ['log line', 'y']) {
      const file = write('lines.cjs', `const c = ${JSON.stringify(line + '\n')}.repeat(5000); (function p() { while (process.stdout.write(c)) {} process.stdout.once('drain', p); })();`);
      const startedAt = Date.now();
      const res = await probeStdioServer({ command: process.execPath, args: [file], timeoutMs: 1500 });
      assert.equal(res.ok, false);
      assert.match(res.error, /timed out|before finishing the handshake/);
      assert.ok(Date.now() - startedAt < 6000);
    }
  }));

test('credential query parameters and token usernames are never printed', () =>
  withTempDir('mcp-doctor-url-', (dir, write) => {
    const host = 'mcp.acme.io/mcp';
    const names = ['password', 'api_token', 'refresh_token', 'private_token', 'x-api-key', 'subscription-key', 'pat'];
    const urls = names.map((n) => `https://${host}?${n}=${CANARY}`);
    urls.push(`https://${host}?password=${CANARY}%40x`, `https://${host}#access_token=${CANARY}`);
    urls.push(`https://${CANARY}:@${host}`, `https://${CANARY}:x-oauth-basic@${host}`, `https://CANARY42@${host}`);
    const file = write('u.json', JSON.stringify({ mcpServers: Object.fromEntries(urls.map((url, i) => [`s${i}`, { url }])) }));
    const report = auditConfigFile(file);
    assert.equal(JSON.stringify(report).includes('CANARY'), false);
    for (const srv of report.servers.slice(0, -1)) assert.ok(srv.findings.some((f) => f.code === 'HARDCODED_SECRET'), srv.name);

    const docs = write('d.json', JSON.stringify({ mcpServers: {
      a: { url: `https://${host}?auth=required` },
      b: { url: `https://${host}?key=documentation` },
      c: { url: `https://${host}?key=YOUR_API_KEY` }
    } }));
    assert.ok(auditConfigFile(docs).servers.every((s) => s.findings.length === 0));
  }));

test('stdio probe redacts secrets derived from env and args', () =>
  withTempDir('mcp-doctor-derived-', async (dir, write) => {
    const script = write('derived.cjs', [
      "console.error(new URL(process.env.DATABASE_URL).password);",
      "console.error(new URL(process.argv[2]).password);",
      "console.error(JSON.stringify(process.env.QUOTED));",
      "console.error('pin=' + process.env.API_PIN_KEY);",
      "process.exit(1);"
    ].join('\n'));
    const res = await probeStdioServer({
      command: process.execPath,
      args: [script, 'postgres:' + '//app:argsecret77@db.internal/app'],
      env: { DATABASE_URL: 'postgres:' + '//app:envsecret88@db.internal/app', QUOTED: 'quo"ted-secret', API_PIN_KEY: 'z9q' },
      timeoutMs: 3000
    });
    for (const value of ['argsecret77', 'envsecret88', 'ted-secret', 'z9q']) assert.equal(res.stderr.includes(value), false, value);
  }));

test('remote entries skip %VAR% and token=$VAR references and send a literal bearer_token', async () => {
  let authorization = '';
  await withHttpServer((req, res) => {
    authorization = req.headers.authorization || '';
    res.writeHead(401).end();
  }, async (port) => {
    await withTempDir('mcp-doctor-bearer-', async (dir, write) => {
      const url = `http://127.0.0.1:${port}/mcp`;
      const file = write('r.json', JSON.stringify({ mcpServers: {
        percent: { url: `${url}?t=%SOME_TOKEN%` },
        assigned: { url, headers: { 'x-auth': 'token=$SOME_TOKEN' } },
        literal: { url, bearer_token: CANARY }
      } }));
      const { stdout } = await execFileAsync(process.execPath, [CLI_PATH, '--file', file, '--probe-remote', '--json'], { encoding: 'utf8' });
      const [percent, assigned, literal] = JSON.parse(stdout)[0].servers;
      assert.equal(percent.probe.reason, 'env-reference');
      assert.equal(assigned.probe.reason, 'env-reference');
      assert.equal(literal.probe.statusCode, 401);
      assert.equal(authorization, `Bearer ${CANARY}`);
      assert.equal(stdout.includes('CANARY'), false);
    });
  });
});

test('passwords starting with my- or your- are hidden and percent-encoded URLs are still probed', async () => {
  let hits = 0;
  await withHttpServer((req, res) => {
    hits += 1;
    res.writeHead(401).end();
  }, async (port) => {
    await withTempDir('mcp-doctor-r4-', async (dir, write) => {
      const host = 'https://mcp.acme.io/mcp';
      const file = write('a.json', JSON.stringify({ mcpServers: {
        my: { url: `${host}?password=my-${CANARY}` },
        your: { url: `${host}?password=your-${CANARY}` }
      } }));
      const report = auditConfigFile(file);
      assert.equal(JSON.stringify(report).includes('CANARY'), false);
      for (const srv of report.servers) assert.ok(srv.findings.some((f) => f.code === 'HARDCODED_SECRET'), srv.name);

      const encoded = write('b.json', JSON.stringify({ mcpServers: { city: { url: `http://127.0.0.1:${port}/mcp?cidade=S%C3%A3o%20Paulo` } } }));
      const { stdout } = await execFileAsync(process.execPath, [CLI_PATH, '--file', encoded, '--probe-remote', '--json'], { encoding: 'utf8' });
      assert.equal(JSON.parse(stdout)[0].servers[0].probe.statusCode, 401);
      assert.ok(hits > 0);
    });
  });
});

test('auditConfigFile discovers Claude Code per-project mcpServers, respects disabledMcpServers, and blocks prototype keys', () =>
  withTempDir('mcp-doctor-claude-projects-', async (dir, write) => {
    const projectSecret = 'ghp_' + 'projectsecret1234567890';
    const file = write(
      '.claude.json',
      JSON.stringify({
        mcpServers: {
          globalSrv: { command: 'node', args: [] }
        },
        projects: {
          '/work/app-a': {
            mcpServers: {
              localTool: { command: 'npx', args: ['-y', '@example/a'], env: { GH_TOKEN: projectSecret } },
              mutedTool: { command: 'node', args: [] }
            },
            disabledMcpServers: ['mutedTool']
          },
          '/work/app-b': {
            mcpServers: {
              localTool: { command: 'node', args: [] }
            }
          },
          '__proto__': {
            mcpServers: {
              polluted: { command: 'node', args: [] }
            }
          }
        }
      })
    );

    const report = auditConfigFile(file, { platform: 'win32' });
    const serialized = JSON.stringify(report);
    assert.equal(serialized.includes(projectSecret), false);
    assert.equal(({}).polluted, undefined);
    assert.equal(report.servers.length, 4);

    const globalSrv = report.servers.find((s) => s.name === 'globalSrv');
    assert.equal(globalSrv.projectPath, undefined);
    assert.equal(globalSrv.disabled, false);

    const appALocal = report.servers.find((s) => s.name === 'localTool' && s.projectPath === '/work/app-a');
    assert.ok(appALocal);
    assert.equal(appALocal.disabled, false);
    assert.ok(appALocal.findings.some((f) => f.code === 'WIN_CMD_WRAPPER'));
    assert.ok(appALocal.findings.some((f) => f.code === 'HARDCODED_SECRET'));

    const appAMuted = report.servers.find((s) => s.name === 'mutedTool' && s.projectPath === '/work/app-a');
    assert.ok(appAMuted);
    assert.equal(appAMuted.disabled, true);

    const appBLocal = report.servers.find((s) => s.name === 'localTool' && s.projectPath === '/work/app-b');
    assert.ok(appBLocal);
    assert.equal(appBLocal.findings.length, 0);

    const { stdout } = await execFileAsync(
      process.execPath,
      [CLI_PATH, '--file', file, '--server', 'localTool'],
      { encoding: 'utf8' }
    ).catch((err) => err);
    assert.match(stdout, /localTool \[\/work\/app-a\]/);
    assert.match(stdout, /localTool \[\/work\/app-b\]/);
  }));

test('probeStdioServer rejects tools/list replies without a tools array', async () =>
  withTempDir('mcp-doctor-badtools-', async (dir, write) => {
    const server = write(
      'bad-tools.cjs',
      [
        "const readline = require('node:readline');",
        "const rl = readline.createInterface({ input: process.stdin });",
        "rl.on('line', (line) => {",
        "  const msg = JSON.parse(line);",
        "  if (msg.method === 'initialize') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', serverInfo: { name: 'bad', version: '1.0.0' }, capabilities: { tools: {} } } }) + '\\n');",
        "  } else if (msg.method === 'tools/list') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { status: 'ok' } }) + '\\n');",
        "  }",
        "});"
      ].join('\n')
    );

    const res = await probeStdioServer({ command: process.execPath, args: [server], timeoutMs: 3000 });
    assert.equal(res.ok, false);
    assert.match(res.error, /tools\/list result/);
  }));

test('auditConfigFile and auditAllClients restrict projects.<path>.mcpServers to Claude Code configs', () =>
  withTempDir('mcp-doctor-non-claude-projects-', (dir, write) => {
    const payload = JSON.stringify({
      mcpServers: {
        rootSrv: { command: 'node', args: [] }
      },
      projects: {
        '/work/app-a': {
          mcpServers: {
            projectOnly: { command: 'node', args: [] }
          }
        }
      }
    });

    const genericJson = write('diagnostic-config.json', payload);
    const cursorJson = write('cursor.json', payload);
    const claudeJson = write('.claude.json', payload);

    const genericReport = auditConfigFile(genericJson, { platform: 'linux' });
    assert.deepEqual(genericReport.servers.map((s) => s.name), ['rootSrv']);

    const customClientReports = auditAllClients({
      platform: 'linux',
      clients: [
        { id: 'cursor', name: 'Cursor', format: 'json', path: cursorJson },
        { id: 'claude-code', name: 'Claude Code', format: 'json', path: claudeJson }
      ]
    });
    assert.deepEqual(customClientReports[0].servers.map((s) => s.name), ['rootSrv']);
    assert.equal(customClientReports[1].servers.length, 2);
    assert.ok(customClientReports[1].servers.some((s) => s.name === 'projectOnly' && s.projectPath === '/work/app-a'));
  }));

test('CLI restricts stdio and remote HTTP probes to the selected project and runs stdio in that project cwd', async () =>
  withTempDir('mcp-doctor-project-isolation-', async (dir, write) => {
    const projectA = path.join(dir, 'project-a');
    const projectB = path.join(dir, 'project-b');
    fs.mkdirSync(projectA);
    fs.mkdirSync(projectB);

    const markerA = path.join(projectA, 'ran-a.txt');
    const markerB = path.join(projectB, 'ran-b.txt');
    const stdioScript = write(
      'srv.cjs',
      [
        "const fs = require('node:fs');",
        "const readline = require('node:readline');",
        'const marker = process.argv[2];',
        'fs.writeFileSync(marker, process.cwd());',
        "const rl = readline.createInterface({ input: process.stdin });",
        "rl.on('line', (line) => {",
        '  const msg = JSON.parse(line);',
        "  if (msg.method === 'initialize') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', serverInfo: { name: 'scoped', version: '1.0.0' }, capabilities: { tools: {} } } }) + '\\n');",
        "  } else if (msg.method === 'tools/list') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [] } }) + '\\n');",
        '  }',
        '});'
      ].join('\n')
    );

    const stdioConfig = write(
      '.claude.json',
      JSON.stringify({
        projects: {
          [projectA]: {
            mcpServers: { shared: { command: process.execPath, args: [stdioScript, markerA] } }
          },
          [projectB]: {
            mcpServers: { shared: { command: process.execPath, args: [stdioScript, markerB] } }
          }
        }
      })
    );

    // Static audit keeps the full inventory across both projects.
    const { stdout: auditOut } = await execFileAsync(
      process.execPath,
      [CLI_PATH, '--file', stdioConfig, '--server', 'shared', '--json'],
      { cwd: projectA, encoding: 'utf8' }
    );
    const auditServers = JSON.parse(auditOut)[0].servers;
    assert.equal(auditServers.length, 2);

    // Probing from projectA only spawns projectA's server and sets cwd to projectA.
    const { stdout: probeAOut } = await execFileAsync(
      process.execPath,
      [CLI_PATH, '--file', stdioConfig, '--probe', '--server', 'shared', '--json'],
      { cwd: projectA, encoding: 'utf8' }
    );
    const probeAServers = JSON.parse(probeAOut)[0].servers;
    const srvA = probeAServers.find((s) => s.projectPath === projectA);
    const srvB = probeAServers.find((s) => s.projectPath === projectB);
    assert.equal(srvA.probe.ok, true);
    assert.equal(fs.realpathSync(fs.readFileSync(markerA, 'utf8')), fs.realpathSync(projectA));
    assert.deepEqual(srvB.probe, { skipped: true, reason: 'other-project' });
    assert.equal(fs.existsSync(markerB), false);

    // Explicit --project from outside selects projectB only.
    fs.rmSync(markerA);
    const { stdout: probeBOut } = await execFileAsync(
      process.execPath,
      [CLI_PATH, '--file', stdioConfig, '--project', projectB, '--probe', '--server', 'shared', '--json'],
      { cwd: dir, encoding: 'utf8' }
    );
    const probeBServers = JSON.parse(probeBOut)[0].servers;
    assert.deepEqual(probeBServers.find((s) => s.projectPath === projectA).probe, { skipped: true, reason: 'other-project' });
    assert.equal(probeBServers.find((s) => s.projectPath === projectB).probe.ok, true);
    assert.equal(fs.realpathSync(fs.readFileSync(markerB, 'utf8')), fs.realpathSync(projectB));
    assert.equal(fs.existsSync(markerA), false);

    // Remote HTTP probing also skips non-selected projects and never sends their headers.
    const hits = [];
    await withHttpServer(
      (req, res) => {
        hits.push({ url: req.url, token: req.headers['x-project-token'] || '' });
        let body = '';
        req.on('data', (c) => { body += c; });
        req.on('end', () => {
          const msg = JSON.parse(body || '{}');
          if (msg.method === 'initialize') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-03-26', serverInfo: { name: 'http-scoped', version: '1.0.0' }, capabilities: { tools: {} } } }));
          } else if (msg.method === 'tools/list') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [] } }));
          } else {
            res.writeHead(202).end();
          }
        });
      },
      async (port) => {
        const httpConfig = path.join(projectA, '.claude.json');
        fs.writeFileSync(
          httpConfig,
          JSON.stringify({
            projects: {
              [projectA]: {
                mcpServers: {
                  shared: { url: `http://127.0.0.1:${port}/a`, headers: { 'x-project-token': 'alpha-tok' } }
                }
              },
              [projectB]: {
                mcpServers: {
                  shared: { url: `http://127.0.0.1:${port}/b`, headers: { 'x-project-token': 'beta-tok' } }
                }
              }
            }
          })
        );
        const { stdout: httpOut } = await execFileAsync(
          process.execPath,
          [CLI_PATH, '--file', httpConfig, '--probe-remote', '--server', 'shared', '--json'],
          { cwd: projectA, encoding: 'utf8' }
        );
        const httpServers = JSON.parse(httpOut)[0].servers;
        assert.equal(httpServers.find((s) => s.projectPath === projectA).probe.ok, true);
        assert.deepEqual(httpServers.find((s) => s.projectPath === projectB).probe, { skipped: true, reason: 'other-project' });
        assert.ok(hits.length > 0);
        assert.ok(hits.every((h) => h.url === '/a' && h.token === 'alpha-tok'));
      }
    );
  }));

test('CLI --server keeps nested project scope in stdio and HTTP probes and matches Windows 8.3 short paths', async () =>
  withTempDir('mcp-doctor-nested-8dot3-', async (dir, write) => {
    const parentDir = path.join(dir, 'parent');
    const nestedDir = path.join(parentDir, 'nested-child-project');
    fs.mkdirSync(nestedDir, { recursive: true });

    const parentMarker = path.join(parentDir, 'parent-ran.txt');
    const stdioScript = write(
      'nested-srv.cjs',
      [
        "const fs = require('node:fs');",
        "const readline = require('node:readline');",
        'if (process.argv[2]) fs.writeFileSync(process.argv[2], process.cwd());',
        "const rl = readline.createInterface({ input: process.stdin });",
        "rl.on('line', (line) => {",
        '  const msg = JSON.parse(line);',
        "  if (msg.method === 'initialize') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', serverInfo: { name: 'nested', version: '1.0.0' }, capabilities: { tools: {} } } }) + '\\n');",
        "  } else if (msg.method === 'tools/list') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [] } }) + '\\n');",
        '  }',
        '});'
      ].join('\n')
    );

    const nestedStdioCfg = write(
      '.claude.json',
      JSON.stringify({
        projects: {
          [parentDir]: {
            mcpServers: { parentOnly: { command: process.execPath, args: [stdioScript, parentMarker] } }
          },
          [nestedDir]: {
            mcpServers: { childOnly: { command: process.execPath, args: [stdioScript] } }
          }
        }
      })
    );

    // Filtering --server parentOnly from inside nestedDir (or with --project nestedDir) must not fall back to parentDir.
    for (const [cwd, extraArgs] of [[nestedDir, []], [dir, ['--project', nestedDir]]]) {
      const { stdout } = await execFileAsync(
        process.execPath,
        [CLI_PATH, '--file', nestedStdioCfg, ...extraArgs, '--probe', '--server', 'parentOnly', '--json'],
        { cwd, encoding: 'utf8' }
      );
      const servers = JSON.parse(stdout)[0].servers;
      assert.equal(servers.length, 1);
      assert.deepEqual(servers[0].probe, { skipped: true, reason: 'other-project' });
      assert.equal(fs.existsSync(parentMarker), false);
    }

    // Even an empty nested project entry keeps parentOnly out of scope when filtering by --server.
    const emptyChildCfg = path.join(parentDir, '.claude.json');
    fs.writeFileSync(
      emptyChildCfg,
      JSON.stringify({
        projects: {
          [parentDir]: {
            mcpServers: { parentOnly: { command: process.execPath, args: [stdioScript, parentMarker] } }
          },
          [nestedDir]: { mcpServers: {} }
        }
      })
    );
    const { stdout: emptyChildOut } = await execFileAsync(
      process.execPath,
      [CLI_PATH, '--file', emptyChildCfg, '--probe', '--server', 'parentOnly', '--json'],
      { cwd: nestedDir, encoding: 'utf8' }
    );
    assert.deepEqual(JSON.parse(emptyChildOut)[0].servers[0].probe, { skipped: true, reason: 'other-project' });
    assert.equal(fs.existsSync(parentMarker), false);

    // Same scope isolation applies to --probe-remote with --server.
    let remoteHits = 0;
    await withHttpServer(
      (req, res) => {
        remoteHits += 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{}');
      },
      async (port) => {
        const httpCfg = path.join(nestedDir, '.claude.json');
        fs.writeFileSync(
          httpCfg,
          JSON.stringify({
            projects: {
              [parentDir]: {
                mcpServers: {
                  parentOnly: { url: `http://127.0.0.1:${port}/parent`, headers: { Authorization: 'Bearer p-tok' } }
                }
              },
              [nestedDir]: {
                mcpServers: {
                  childOnly: { url: `http://127.0.0.1:${port}/child` }
                }
              }
            }
          })
        );
        for (const [cwd, extraArgs] of [[nestedDir, []], [dir, ['--project', nestedDir]]]) {
          const { stdout } = await execFileAsync(
            process.execPath,
            [CLI_PATH, '--file', httpCfg, ...extraArgs, '--probe-remote', '--server', 'parentOnly', '--json'],
            { cwd, encoding: 'utf8' }
          );
          assert.deepEqual(JSON.parse(stdout)[0].servers[0].probe, { skipped: true, reason: 'other-project' });
        }
        assert.equal(remoteHits, 0);
      }
    );

    if (process.platform === 'win32') {
      const shortNested = execFileSync('cmd.exe', ['/c', `for %I in ("${nestedDir}") do @echo %~sI`], {
        windowsVerbatimArguments: true,
        encoding: 'utf8'
      }).trim();
      if (shortNested && shortNested.toLowerCase() !== nestedDir.toLowerCase()) {
        const shortCfg = path.join(dir, 'short', '.claude.json');
        fs.mkdirSync(path.dirname(shortCfg));
        fs.writeFileSync(
          shortCfg,
          JSON.stringify({
            projects: {
              [shortNested]: {
                mcpServers: { childOnly: { command: process.execPath, args: [stdioScript] } }
              }
            }
          })
        );
        const { stdout: longCwdOut } = await execFileAsync(
          process.execPath,
          [CLI_PATH, '--file', shortCfg, '--probe', '--json'],
          { cwd: nestedDir, encoding: 'utf8' }
        );
        assert.equal(JSON.parse(longCwdOut)[0].servers[0].probe.ok, true);

        const longCfg = path.join(dir, 'long', '.claude.json');
        fs.mkdirSync(path.dirname(longCfg));
        fs.writeFileSync(
          longCfg,
          JSON.stringify({
            projects: {
              [nestedDir]: {
                mcpServers: { childOnly: { command: process.execPath, args: [stdioScript] } }
              }
            }
          })
        );
        const { stdout: shortCwdOut } = await execFileAsync(
          process.execPath,
          [CLI_PATH, '--file', longCfg, '--probe', '--json'],
          { cwd: shortNested, encoding: 'utf8' }
        );
        assert.equal(JSON.parse(shortCwdOut)[0].servers[0].probe.ok, true);
      }
    }
  }));

test('CLI passive audit without probe flags does not resolve project directories on disk', async () =>
  withTempDir('mcp-doctor-passive-no-realpath-', async (dir, write) => {
    const histA = path.join(dir, 'hist-a');
    const histB = path.join(dir, 'hist-b');
    const cfg = write(
      '.claude.json',
      JSON.stringify({
        projects: {
          [histA]: { mcpServers: {} },
          [histB]: { mcpServers: {} }
        }
      })
    );
    const preload = write(
      'preload-passive.cjs',
      [
        "const fs = require('node:fs');",
        'let calls = 0;',
        'const track = (fn) => function (...args) {',
        "  if (String(args[0] || '').includes('hist-')) calls += 1;",
        '  return fn.apply(this, args);',
        '};',
        'const orig = fs.realpathSync;',
        'const wrapped = track(orig);',
        'wrapped.native = track(orig.native);',
        'fs.realpathSync = wrapped;',
        'process.on("beforeExit", () => { process.stderr.write("REALPATH_CALLS=" + calls + "\\n"); });'
      ].join('\n')
    );
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      ['-r', preload, CLI_PATH, '--file', cfg, '--json'],
      { cwd: dir, encoding: 'utf8' }
    );
    assert.deepEqual(JSON.parse(stdout)[0].servers, []);
    assert.match(stderr, /REALPATH_CALLS=0\b/);
  }));
