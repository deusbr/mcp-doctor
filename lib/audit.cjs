'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const MAX_CONFIG_BYTES = 2 * 1024 * 1024;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const WIN_WRAPPER_BINS = new Set(['npx', 'npm', 'pnpm', 'yarn', 'pnpx', 'bunx']);
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const SECRET_PATTERNS = [
  { name: 'Private key block', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{16,}/ },
  { name: 'OpenAI-style key', re: /\bsk-(?!ant-)[A-Za-z0-9_-]{16,}/ },
  { name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{20,}\b/ },
  { name: 'GitHub PAT', re: /\b(?:ghp|github_pat)_[A-Za-z0-9_]{16,}/ },
  { name: 'GitHub OAuth/App token', re: /\b(?:gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}/ },
  { name: 'npm token', re: /\bnpm_[A-Za-z0-9]{20,}/ },
  { name: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/ },
  { name: 'AWS access key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ }
];

const BEARER_INLINE_RE = /\bBearer\s+(?!\$|\{|\<)[A-Za-z0-9._~+/-]{20,}=*(?=$|[\s"'`,;)\]&])/i;

function defaultClients(
  home = os.homedir(),
  appdata = process.env.APPDATA || null,
  platform = process.platform
) {
  const roamingDir =
    appdata ||
    (platform === 'win32'
      ? path.join(home, 'AppData', 'Roaming')
      : platform === 'darwin'
        ? path.join(home, 'Library', 'Application Support')
        : path.join(home, '.config'));

  const claudeDesktop =
    platform === 'darwin'
      ? path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json')
      : platform === 'win32'
        ? path.join(roamingDir, 'Claude', 'claude_desktop_config.json')
        : path.join(home, '.config', 'Claude', 'claude_desktop_config.json');

  const vscodeMcp =
    platform === 'darwin'
      ? path.join(home, 'Library', 'Application Support', 'Code', 'User', 'mcp.json')
      : platform === 'win32'
        ? path.join(roamingDir, 'Code', 'User', 'mcp.json')
        : path.join(home, '.config', 'Code', 'User', 'mcp.json');

  return [
    { id: 'claude-desktop', name: 'Claude Desktop', format: 'json', path: claudeDesktop },
    { id: 'claude-code', name: 'Claude Code', format: 'json', path: path.join(home, '.claude.json') },
    { id: 'cursor', name: 'Cursor', format: 'json', path: path.join(home, '.cursor', 'mcp.json') },
    {
      id: 'codex',
      name: 'Codex',
      format: 'toml',
      path: path.join(process.env.CODEX_HOME || path.join(home, '.codex'), 'config.toml')
    },
    { id: 'gemini-cli', name: 'Gemini CLI', format: 'json', path: path.join(home, '.gemini', 'settings.json') },
    {
      id: 'antigravity',
      name: 'Antigravity',
      format: 'json',
      path: path.join(home, '.gemini', 'antigravity', 'mcp_config.json')
    },
    { id: 'vscode', name: 'VS Code', format: 'json', path: vscodeMcp }
  ];
}

function estimateTokens(value) {
  const text = typeof value === 'string' ? value : JSON.stringify(value || '');
  return Math.ceil(Buffer.byteLength(text, 'utf8') / 4);
}

function stripTomlComment(raw) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote === '"' && ch === '\\') {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#') {
      return raw.slice(0, i).trim();
    }
  }
  return raw.trim();
}

function splitTopLevelCommas(inner) {
  const parts = [];
  let start = 0;
  let quote = null;
  let escaped = false;
  let depth = 0;

  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote === '"' && ch === '\\') {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '{' || ch === '[') {
      depth += 1;
    } else if (ch === '}' || ch === ']') {
      depth = Math.max(0, depth - 1);
    } else if (ch === ',' && depth === 0) {
      const seg = inner.slice(start, i).trim();
      if (seg) parts.push(seg);
      start = i + 1;
    }
  }
  const tail = inner.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function stripJsonc(raw) {
  const input = String(raw || '').replace(/^\uFEFF/, '');
  let noComments = '';
  let inString = false;
  let escaped = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inString) {
      noComments += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      noComments += ch;
      continue;
    }

    if (ch === '/' && input[i + 1] === '/') {
      i += 2;
      while (i < input.length && input[i] !== '\n') i += 1;
      if (i < input.length && input[i] === '\n') noComments += '\n';
      continue;
    }

    if (ch === '/' && input[i + 1] === '*') {
      i += 2;
      while (i < input.length && !(input[i] === '*' && input[i + 1] === '/')) {
        if (input[i] === '\n') noComments += '\n';
        i += 1;
      }
      i += 1;
      continue;
    }

    noComments += ch;
  }

  let out = '';
  inString = false;
  escaped = false;
  for (let i = 0; i < noComments.length; i += 1) {
    const ch = noComments[i];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === ',') {
      let j = i + 1;
      while (j < noComments.length && /\s/.test(noComments[j])) j += 1;
      if (noComments[j] === '}' || noComments[j] === ']') {
        continue;
      }
    }

    out += ch;
  }

  return out;
}

function unquoteTomlKey(rawKey) {
  const key = rawKey.trim();
  if ((key.startsWith('"') && key.endsWith('"')) || (key.startsWith("'") && key.endsWith("'"))) {
    return key.slice(1, -1);
  }
  return key;
}

function splitTomlDottedKey(rawKey) {
  const parts = [];
  let start = 0;
  let quote = null;
  let escaped = false;

  for (let i = 0; i < rawKey.length; i += 1) {
    const ch = rawKey[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote === '"' && ch === '\\') {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '.') {
      const seg = unquoteTomlKey(rawKey.slice(start, i));
      if (seg) parts.push(seg);
      start = i + 1;
    }
  }
  const tail = unquoteTomlKey(rawKey.slice(start));
  if (tail) parts.push(tail);
  return parts;
}

function ensureOwnObject(target, key) {
  if (!Object.hasOwn(target, key) || !target[key] || typeof target[key] !== 'object' || Array.isArray(target[key])) {
    target[key] = {};
  }
  return target[key];
}

function setNestedSafe(target, keys, value) {
  if (!keys.length || keys.some((k) => UNSAFE_KEYS.has(k))) return;
  let obj = target;
  for (let i = 0; i < keys.length - 1; i += 1) {
    const k = keys[i];
    obj = ensureOwnObject(obj, k);
  }
  obj[keys[keys.length - 1]] = value;
}

function bracketDepthDelta(str) {
  let delta = 0;
  let quote = null;
  let escaped = false;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote === '"' && ch === '\\') {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '[' || ch === '{') {
      delta += 1;
    } else if (ch === ']' || ch === '}') {
      delta -= 1;
    }
  }
  return delta;
}

function parseTomlValue(raw) {
  const trimmed = stripTomlComment(raw);
  if (trimmed.startsWith('"')) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return trimmed;
    }
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1);
  }
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevelCommas(inner).map((item) => parseTomlValue(item));
  }
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const obj = {};
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return obj;
    for (const pair of splitTopLevelCommas(inner)) {
      const eq = pair.indexOf('=');
      if (eq === -1) continue;
      const key = unquoteTomlKey(pair.slice(0, eq));
      if (!UNSAFE_KEYS.has(key)) {
        obj[key] = parseTomlValue(pair.slice(eq + 1));
      }
    }
    return obj;
  }
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) return Number(trimmed);
  return trimmed;
}

function parseTomlServers(text) {
  const servers = {};
  let currentServer = null;
  let subKey = null;
  const lines = String(text || '').split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = stripTomlComment(lines[idx]);
    if (!line) continue;

    const header = line.match(/^\[([^\]]+)\]$/);
    if (header) {
      const section = header[1].trim();
      const subMatch = section.match(/^mcp_servers\.(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_.-]+))\.(env|headers|http_headers)$/);
      const srvMatch = section.match(/^mcp_servers\.(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_.-]+))$/);
      if (subMatch) {
        const candidateServer = subMatch[1] || subMatch[2] || subMatch[3];
        if (UNSAFE_KEYS.has(candidateServer)) {
          currentServer = null;
          subKey = null;
        } else {
          currentServer = candidateServer;
          subKey = subMatch[4];
          const srvObj = ensureOwnObject(servers, currentServer);
          ensureOwnObject(srvObj, subKey);
        }
      } else if (srvMatch) {
        const candidateServer = srvMatch[1] || srvMatch[2] || srvMatch[3];
        if (UNSAFE_KEYS.has(candidateServer)) {
          currentServer = null;
          subKey = null;
        } else {
          currentServer = candidateServer;
          subKey = null;
          ensureOwnObject(servers, currentServer);
        }
      } else {
        currentServer = null;
        subKey = null;
      }
      continue;
    }

    if (!currentServer) continue;
    const kv = line.match(/^((?:[A-Za-z0-9_-]+|"[^"]+"|'[^']+')(?:\.(?:[A-Za-z0-9_-]+|"[^"]+"|'[^']+'))*)\s*=\s*(.+)$/);
    if (!kv) continue;

    let rawVal = kv[2];
    let depth = bracketDepthDelta(rawVal);
    while (depth > 0 && idx + 1 < lines.length) {
      idx += 1;
      const nextPart = stripTomlComment(lines[idx]);
      if (!nextPart) continue;
      rawVal += ' ' + nextPart;
      depth += bracketDepthDelta(nextPart);
    }

    const val = parseTomlValue(rawVal);
    if (subKey) {
      const key = unquoteTomlKey(kv[1]);
      if (key && !UNSAFE_KEYS.has(key)) {
        const srvObj = ensureOwnObject(servers, currentServer);
        const subObj = ensureOwnObject(srvObj, subKey);
        subObj[key] = val;
      }
    } else {
      const parts = splitTomlDottedKey(kv[1]);
      setNestedSafe(servers[currentServer], parts, val);
    }
  }
  return servers;
}

function findSecretPattern(value, { allowBearer = false } = {}) {
  const text = String(value || '');
  for (const pat of SECRET_PATTERNS) {
    if (pat.re.test(text)) return pat.name;
  }
  if (allowBearer && BEARER_INLINE_RE.test(text)) {
    return 'Bearer token';
  }
  return null;
}

function redactSecretsInString(value) {
  let out = String(value || '');
  for (const pat of SECRET_PATTERNS) {
    out = out.replace(new RegExp(pat.re.source, pat.re.flags.includes('g') ? pat.re.flags : pat.re.flags + 'g'), '[REDACTED]');
  }
  out = out.replace(new RegExp(BEARER_INLINE_RE.source, 'gi'), 'Bearer [REDACTED]');
  return out;
}

function redactRemoteUrl(urlStr) {
  let out = redactSecretsInString(urlStr);
  try {
    const parsed = new URL(out);
    if (parsed.password) {
      parsed.password = 'REDACTED';
      out = parsed.toString();
    }
  } catch {}
  return out;
}

function checkRemoteUrl(urlStr, findings) {
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    findings.push({ severity: 'error', code: 'INVALID_URL', message: 'Malformed remote URL.' });
    return;
  }
  if (parsed.protocol === 'http:' && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    findings.push({
      severity: 'warn',
      code: 'INSECURE_HTTP_URL',
      message: `Remote MCP URL uses unencrypted http:// on non-loopback host "${parsed.hostname}"; prefer https://.`
    });
  }
  if (parsed.password) {
    findings.push({
      severity: 'warn',
      code: 'HARDCODED_SECRET',
      message: 'Remote URL embeds basic-auth credentials; move credentials to secure env/vault storage.'
    });
  } else {
    const urlSecret = findSecretPattern(urlStr);
    if (urlSecret) {
      findings.push({
        severity: 'warn',
        code: 'HARDCODED_SECRET',
        message: `Remote URL contains ${urlSecret}; avoid embedding plaintext credentials in URLs.`
      });
    }
  }
}

function auditServerEntry(name, def, platform = process.platform) {
  const findings = [];
  if (!def || typeof def !== 'object' || Array.isArray(def)) {
    findings.push({ severity: 'error', code: 'INVALID_ENTRY', message: 'Server definition must be an object.' });
    return { name, command: '', args: [], disabled: false, findings };
  }

  const disabled = def.disabled === true || def.enabled === false;
  const remoteUrl = [def.url, def.serverUrl, def.httpUrl].find((u) => typeof u === 'string' && u.trim().length > 0);
  const isRemote = Boolean(remoteUrl);

  if (isRemote) {
    checkRemoteUrl(remoteUrl.trim(), findings);
  } else if (typeof def.command !== 'string' || !def.command.trim()) {
    findings.push({ severity: 'error', code: 'MISSING_COMMAND', message: 'Missing stdio "command" (or remote "url").' });
  }

  if (typeof def.command === 'string' && def.command.trim()) {
    const cmd = def.command.trim();
    const base = path.basename(cmd).toLowerCase();
    if (platform === 'win32' && (WIN_WRAPPER_BINS.has(base) || /\.(?:cmd|bat)$/i.test(base))) {
      findings.push({
        severity: 'warn',
        code: 'WIN_CMD_WRAPPER',
        message: `Direct "${cmd}" on Windows often fails in MCP GUI hosts or Node spawn; prefer "cmd" with ["/c", "${cmd}", ...].`
      });
    }
    if (path.isAbsolute(cmd) && !fs.existsSync(cmd)) {
      findings.push({
        severity: 'error',
        code: 'COMMAND_NOT_FOUND',
        message: `Executable path does not exist: ${cmd}`
      });
    }
  }

  if (def.args !== undefined && !Array.isArray(def.args)) {
    findings.push({ severity: 'error', code: 'INVALID_ARGS', message: '"args" must be an array of strings.' });
  }

  if (Array.isArray(def.args)) {
    for (let i = 0; i < def.args.length; i += 1) {
      const arg = def.args[i];
      if (typeof arg !== 'string') continue;
      if (path.isAbsolute(arg) && !fs.existsSync(arg)) {
        findings.push({
          severity: 'warn',
          code: 'MISSING_ARG_PATH',
          message: `Referenced path in args does not exist: ${redactSecretsInString(arg)}`
        });
      }
      const argSecret = findSecretPattern(arg, { allowBearer: true });
      if (argSecret) {
        findings.push({
          severity: 'warn',
          code: 'HARDCODED_SECRET',
          message: `Arg #${i + 1} matches ${argSecret}; avoid committing plaintext credentials in args.`
        });
      }
    }
  }

  if (def.env && typeof def.env === 'object' && !Array.isArray(def.env)) {
    for (const [k, v] of Object.entries(def.env)) {
      const patName = findSecretPattern(v, { allowBearer: true });
      if (patName) {
        findings.push({
          severity: 'warn',
          code: 'HARDCODED_SECRET',
          message: `Env "${k}" matches ${patName}; avoid committing plaintext credentials.`
        });
      }
    }
  }

  for (const headerField of ['headers', 'http_headers']) {
    const hdrObj = def[headerField];
    if (hdrObj && typeof hdrObj === 'object' && !Array.isArray(hdrObj)) {
      for (const [k, v] of Object.entries(hdrObj)) {
        const patName = findSecretPattern(v, { allowBearer: true });
        if (patName) {
          findings.push({
            severity: 'warn',
            code: 'HARDCODED_SECRET',
            message: `Header "${k}" (${headerField}) matches ${patName}; avoid committing plaintext credentials.`
          });
        }
      }
    }
  }

  const rawArgs = Array.isArray(def.args) ? def.args : [];
  const safeArgs = rawArgs.map((arg) => (typeof arg === 'string' ? redactSecretsInString(arg) : arg));
  const safeCommand = def.command ? String(def.command) : remoteUrl ? redactRemoteUrl(remoteUrl.trim()) : '';

  const entry = {
    name,
    command: safeCommand,
    args: safeArgs,
    disabled,
    findings
  };

  if (rawArgs.some((arg, i) => arg !== safeArgs[i])) {
    Object.defineProperty(entry, '_probeArgs', {
      value: rawArgs,
      enumerable: false,
      configurable: true
    });
  }

  if (def.env && typeof def.env === 'object' && !Array.isArray(def.env)) {
    const sanitizedEnv = {};
    for (const [k, v] of Object.entries(def.env)) {
      if (v !== undefined && v !== null) sanitizedEnv[k] = String(v);
    }
    // Keep env non-enumerable so JSON output never leaks secrets while --probe can forward it.
    Object.defineProperty(entry, '_probeEnv', {
      value: sanitizedEnv,
      enumerable: false,
      configurable: true
    });
  }

  return entry;
}

function auditConfigFile(filePath, options = {}) {
  const platform = options.platform || process.platform;
  const format = options.format || (filePath.endsWith('.toml') ? 'toml' : 'json');
  const result = {
    path: filePath,
    format,
    exists: false,
    servers: [],
    errors: []
  };

  if (!fs.existsSync(filePath)) return result;
  result.exists = true;

  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink()) {
    result.errors.push({ severity: 'error', code: 'SYMLINK_REJECTED', message: 'Config path is a symlink.' });
    return result;
  }
  if (!st.isFile() || st.size > MAX_CONFIG_BYTES) {
    result.errors.push({ severity: 'error', code: 'UNSAFE_FILE', message: 'Config is not a regular file or exceeds 2 MB.' });
    return result;
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  let servers = {};
  if (format === 'toml') {
    servers = parseTomlServers(raw);
  } else {
    try {
      const cleaned = stripJsonc(raw).trim();
      const parsed = cleaned ? JSON.parse(cleaned) : {};
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        result.errors.push({ severity: 'error', code: 'INVALID_JSON_ROOT', message: 'JSON root must be an object.' });
        return result;
      }
      if (parsed.mcpServers && typeof parsed.mcpServers === 'object' && !Array.isArray(parsed.mcpServers)) {
        for (const [key, val] of Object.entries(parsed.mcpServers)) {
          if (!UNSAFE_KEYS.has(key)) servers[key] = val;
        }
      }
      if (parsed.servers && typeof parsed.servers === 'object' && !Array.isArray(parsed.servers)) {
        for (const [key, val] of Object.entries(parsed.servers)) {
          if (!UNSAFE_KEYS.has(key)) servers[key] = val;
        }
      }
    } catch (err) {
      result.errors.push({ severity: 'error', code: 'JSON_PARSE_ERROR', message: err.message });
      return result;
    }
  }

  for (const [name, def] of Object.entries(servers)) {
    result.servers.push(auditServerEntry(name, def, platform));
  }
  return result;
}

function auditAllClients(options = {}) {
  const clients = options.clients || defaultClients(options.home, options.appdata, options.platform);
  const clientFilter = Array.isArray(options.clientIds) && options.clientIds.length > 0
    ? new Set(options.clientIds.map((c) => String(c).toLowerCase()))
    : null;

  return clients
    .filter((client) => !clientFilter || clientFilter.has(client.id.toLowerCase()))
    .map((client) => ({
      id: client.id,
      name: client.name,
      ...auditConfigFile(client.path, { format: client.format, platform: options.platform })
    }));
}

module.exports = {
  MAX_CONFIG_BYTES,
  defaultClients,
  estimateTokens,
  stripJsonc,
  parseTomlValue,
  parseTomlServers,
  auditServerEntry,
  auditConfigFile,
  auditAllClients
};
