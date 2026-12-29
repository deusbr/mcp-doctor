'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { parse: parseToml } = require('./vendor/smol-toml.cjs');

const MAX_CONFIG_BYTES = 2 * 1024 * 1024;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const WIN_WRAPPER_BINS = new Set(['npx', 'npm', 'pnpm', 'yarn', 'pnpx', 'bunx']);
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const KNOWN_CLIENT_IDS = [
  'claude-desktop',
  'claude-code',
  'cursor',
  'codex',
  'gemini-cli',
  'antigravity',
  'vscode'
];

const SECRET_PATTERNS = [
  { name: 'Private key block', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{16,}/ },
  { name: 'OpenRouter API key', re: /\bsk-or-v1-[A-Za-z0-9]{20,}/ },
  { name: 'OpenAI-style key', re: /\bsk-(?!ant-|or-v1-)[A-Za-z0-9_-]{16,}/ },
  { name: 'Stripe key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/ },
  { name: 'Groq API key', re: /\bgsk_[A-Za-z0-9]{20,}/ },
  { name: 'xAI API key', re: /\bxai-[A-Za-z0-9]{20,}/ },
  { name: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/ },
  { name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{20,}\b/ },
  { name: 'GitHub PAT', re: /\b(?:ghp|github_pat)_[A-Za-z0-9_]{16,}/ },
  { name: 'GitHub OAuth/App token', re: /\b(?:gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}/ },
  { name: 'npm token', re: /\bnpm_[A-Za-z0-9]{20,}/ },
  { name: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/ },
  { name: 'AWS access key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: 'Discord webhook URL', re: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,}/ },
  { name: 'JWT token', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ }
];

const BEARER_INLINE_RE = /\bBearer\s+(?!\$|\{|\<)[A-Za-z0-9._~+/-]{20,}=*(?=$|[\s"'`,;)\]&])/i;
const CRED_URL_SCHEME_RE = /\b(?:https?|wss?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\//gi;
const DB_URL_SCHEME_RE = /^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\//i;
const PLACEHOLDER_PASS_RE = /^(?:\$\{[^}]+\}|\{\{[^}]+\}\}|<[^>]+>|\[[^\]]+\]|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z0-9_]+%|\$\([^)]+\)|\$env:[A-Za-z_][A-Za-z0-9_]*|your[-_]?pass(?:word)?|your[-_]?secret|placeholder|redacted|changeme|change[-_]?me|\*{3,}|x{3,}|•{3,})$/i;
const GENERIC_DOC_PASS_RE = /^(?:pass(?:word|wd)?|pwd|secret)$/i;
const GENERIC_DOC_USER_RE = /^(?:|user(?:name)?|db_?user|admin|root|postgres|mysql|mariadb|mongo(?:db)?|redis|amqp|guest)$/i;
const GENERIC_DOC_HOST_RE = /^(?:localhost|127\.0\.0\.1|\[::1\]|host|hostname|db|example\.(?:com|org|net)|[a-z0-9-]+\.example\.(?:com|org|net))$/i;

// References that are expanded by the MCP client or shell, not literal secrets.
const REF_SPAN_RE = /\$\{[^}]*\}|\$\([^)]*\)|\$env:[A-Za-z_]\w*|\{env:[^}]*\}/g;
const URL_REF_RE = /\$\{[^}]*\}|\$env:[A-Za-z_]\w*|\{env:[^}]*\}|(?:^|[\/=:@])\$[A-Za-z_]\w*(?=$|[\/:@&?])|%[A-Za-z_]\w{2,}%(?![0-9A-Fa-f]{2})/;
const HEADER_REF_RE = /\$\{[^}]*\}|\$env:[A-Za-z_]\w*|\{env:[^}]*\}|(?:^|[\s=:])\$[A-Za-z_]\w*(?=$|[\s;,&])|%[A-Za-z_]\w*%/;
// Query and fragment parameters that usually carry credentials.
const QUERY_SECRET_RE = /([?&#](?:(?:[A-Za-z0-9]+[-_])*(?:token|secret|password|passwd)|(?:x[-_])?api[-_]?key|(?:subscription|access|private|auth)[-_]?key|(?:access|refresh|private|auth|id|api)token|clientsecret|key|auth|pwd|pat|sig|signature)=)([^&#\s"'`<>]+)/gi;
const URL_USERINFO_RE = /\b((?:https?|wss?):\/\/)([^\/\s?#"'`<>]+)(?=@)/gi;
const DOC_QUERY_VALUE_RE = /^(?:your(?:[-_][a-z]+){1,4}|my(?:[-_](?:api|access|secret|auth|key|token|password|here))+|required|optional|documentation|enabled|disabled)$/i;
// Passwords that mean "the username is the token".
const TOKEN_AS_USER_PASS_RE = /^(?:|x-oauth-basic|x-access-token)$/i;

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function isPlaceholderText(text) {
  return PLACEHOLDER_PASS_RE.test(text) || GENERIC_DOC_PASS_RE.test(text) || URL_REF_RE.test(text);
}

function isLiteralSecret(value) {
  const text = safeDecode(value);
  return text.length >= 8 && !isPlaceholderText(text) && !DOC_QUERY_VALUE_RE.test(text);
}

// Splits http(s)/ws(s) userinfo and decides which parts to hide and whether to warn.
function inspectUserinfo(userinfo) {
  const colon = userinfo.replace(REF_SPAN_RE, (ref) => '_'.repeat(ref.length)).indexOf(':');
  const user = colon === -1 ? userinfo : userinfo.slice(0, colon);
  const pass = colon === -1 ? '' : userinfo.slice(colon + 1);
  const userIsToken = TOKEN_AS_USER_PASS_RE.test(pass);
  const literalUser = Boolean(user) && !isPlaceholderText(safeDecode(user));
  const email = safeDecode(user).includes('@');
  const hideUser = userIsToken && literalUser && !email;
  const minLength = colon === -1 ? 16 : 8;
  return {
    hidden: hideUser ? `[REDACTED]${colon === -1 ? '' : `:${pass}`}` : userinfo,
    warn: hideUser && user.length >= minLength
  };
}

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

function sanitizeTomlValue(value) {
  if (value === null || value === undefined) return value;
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeTomlValue(item));
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (UNSAFE_KEYS.has(k)) continue;
      out[k] = sanitizeTomlValue(v);
    }
    return out;
  }
  return value;
}

function parseTomlValue(raw) {
  const input = String(raw || '').trim();
  if (!input) return '';
  try {
    const parsed = parseToml(`v = ${input}`);
    return sanitizeTomlValue(parsed.v);
  } catch {
    return stripTomlComment(input);
  }
}

function parseTomlServers(text) {
  const cleaned = String(text || '').replace(/^\uFEFF/, '');
  if (!cleaned.trim()) return {};
  const parsed = parseToml(cleaned);
  if (!parsed || typeof parsed !== 'object' || !parsed.mcp_servers || typeof parsed.mcp_servers !== 'object' || Array.isArray(parsed.mcp_servers)) {
    return {};
  }
  return sanitizeTomlValue(parsed.mcp_servers);
}

function isPlaceholderUrlPassword(pass, user, hostPart) {
  if (PLACEHOLDER_PASS_RE.test(pass)) return true;
  if (!GENERIC_DOC_PASS_RE.test(pass)) return false;
  const hostOnly = hostPart.startsWith('[')
    ? hostPart.replace(/\]:\d+$/, ']')
    : hostPart.replace(/:\d+$/, '');
  return GENERIC_DOC_USER_RE.test(user) && GENERIC_DOC_HOST_RE.test(hostOnly);
}

function findUrlCredentialMatch(text) {
  const src = String(text || '');
  const matches = [];
  for (const m of src.matchAll(CRED_URL_SCHEME_RE)) {
    const start = m.index;
    const prevChar = start > 0 ? src[start - 1] : '';
    const closingQuote = prevChar === '"' || prevChar === "'" || prevChar === '`' ? prevChar : null;
    const closingPair = prevChar === '(' ? ')' : prevChar === '<' ? '>' : null;
    const restStart = start + m[0].length;

    let end = restStart;
    while (end < src.length) {
      const ch = src[end];
      if (/\s/.test(ch)) break;
      if (closingQuote && ch === closingQuote && src[end - 1] !== '\\') break;
      if (closingPair && ch === closingPair) break;
      if (ch === ':' && src.slice(end, end + 3) === '://') break;
      end += 1;
    }

    const rawUrl = src.slice(restStart, end);
    const pathStart = rawUrl.search(/[/?#]/);
    const beforePath = pathStart === -1 ? rawUrl : rawUrl.slice(0, pathStart);

    let authority;
    if (beforePath.includes('@')) {
      authority = beforePath;
    } else {
      if (!beforePath.includes(':')) continue;
      if (/^(?:\[[^\]]+\]|[^:]+):(?:\d{1,5}|\$\{[^}]+\}|\$[A-Za-z0-9_]+)$/.test(beforePath)) continue;
      const qIdx = rawUrl.search(/[?#]/);
      const beforeQuery = qIdx === -1 ? rawUrl : rawUrl.slice(0, qIdx);
      if (!beforeQuery.includes('@')) continue;
      authority = beforeQuery;
    }

    const atIdx = authority.lastIndexOf('@');
    const userinfo = authority.slice(0, atIdx);
    const hostPart = authority.slice(atIdx + 1).split(/[/?#]/, 1)[0];
    if (!hostPart) continue;

    // Colons inside ${env:X} or ${VAR:-default} do not separate user from password.
    const colonIdx = userinfo.replace(REF_SPAN_RE, (ref) => '_'.repeat(ref.length)).indexOf(':');
    if (colonIdx === -1) continue;
    const user = userinfo.slice(0, colonIdx);
    const pass = userinfo.slice(colonIdx + 1);
    if (!pass || isPlaceholderUrlPassword(pass, user, hostPart)) continue;

    matches.push({
      scheme: m[0],
      passStart: restStart + colonIdx + 1,
      passEnd: restStart + atIdx
    });
  }
  return matches;
}

function findSecretPattern(value, { allowBearer = false, allowUrlCreds = true } = {}) {
  const text = String(value || '');
  for (const pat of SECRET_PATTERNS) {
    if (pat.re.test(text)) return pat.name;
  }
  if (allowBearer && BEARER_INLINE_RE.test(text)) {
    return 'Bearer token';
  }
  if (allowUrlCreds) {
    const urlCreds = findUrlCredentialMatch(text);
    if (urlCreds.length > 0) {
      return DB_URL_SCHEME_RE.test(urlCreds[0].scheme) ? 'Database URL credentials' : 'URL basic-auth credentials';
    }
    if (Array.from(text.matchAll(QUERY_SECRET_RE)).some((m) => isLiteralSecret(m[2]))) {
      return 'URL query credential';
    }
    if (Array.from(text.matchAll(URL_USERINFO_RE)).some((m) => inspectUserinfo(m[2]).warn)) {
      return 'URL token credential';
    }
  }
  return null;
}

function redactSecretsInString(value) {
  // Token-as-username goes first, before the password pass rewrites the userinfo.
  let out = String(value || '').replace(URL_USERINFO_RE, (match, scheme, userinfo) => scheme + inspectUserinfo(userinfo).hidden);
  const urlMatches = findUrlCredentialMatch(out);
  if (urlMatches.length > 0) {
    let rebuilt = '';
    let cursor = 0;
    for (const m of urlMatches) {
      rebuilt += out.slice(cursor, m.passStart) + '[REDACTED]';
      cursor = m.passEnd;
    }
    rebuilt += out.slice(cursor);
    out = rebuilt;
  }
  const hide = (match, prefix, secret) => (isLiteralSecret(secret) ? `${prefix}[REDACTED]` : match);
  out = out.replace(QUERY_SECRET_RE, hide);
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
    if (parsed.password && !URL_REF_RE.test(out)) {
      let decodedPass = parsed.password;
      let decodedUser = parsed.username || '';
      try {
        decodedPass = decodeURIComponent(decodedPass);
        decodedUser = decodeURIComponent(decodedUser);
      } catch {}
      if (!isPlaceholderUrlPassword(decodedPass, decodedUser, parsed.host)) {
        parsed.password = 'REDACTED';
        out = parsed.toString();
      }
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
  const hostname = parsed.hostname.toLowerCase();
  if (parsed.protocol === 'http:' && !LOOPBACK_HOSTS.has(hostname)) {
    findings.push({
      severity: 'warn',
      code: 'INSECURE_HTTP_URL',
      message: `Remote MCP URL uses unencrypted http:// on non-loopback host "${parsed.hostname}"; prefer https://.`
    });
  } else if (parsed.protocol === 'ws:' && !LOOPBACK_HOSTS.has(hostname)) {
    findings.push({
      severity: 'warn',
      code: 'INSECURE_WS_URL',
      message: `Remote MCP URL uses unencrypted ws:// on non-loopback host "${parsed.hostname}"; prefer wss://.`
    });
  }
  if (parsed.password && (findUrlCredentialMatch(urlStr).length > 0 || !URL_REF_RE.test(urlStr))) {
    let decodedPass = parsed.password;
    try {
      decodedPass = decodeURIComponent(parsed.password);
    } catch {}
    let decodedUser = parsed.username || '';
    try {
      decodedUser = decodeURIComponent(decodedUser);
    } catch {}
    if (!isPlaceholderUrlPassword(decodedPass, decodedUser, parsed.host)) {
      findings.push({
        severity: 'warn',
        code: 'HARDCODED_SECRET',
        message: 'Remote URL embeds basic-auth credentials; move credentials to secure env/vault storage.'
      });
    }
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
    const shownCmd = redactSecretsInString(cmd);
    const cmdSecret = findSecretPattern(cmd, { allowBearer: true });
    if (cmdSecret) {
      findings.push({
        severity: 'warn',
        code: 'HARDCODED_SECRET',
        message: `Command matches ${cmdSecret}; avoid committing plaintext credentials in "command".`
      });
    }
    const base = path.basename(cmd).toLowerCase();
    if (platform === 'win32' && (WIN_WRAPPER_BINS.has(base) || /\.(?:cmd|bat)$/i.test(base))) {
      findings.push({
        severity: 'warn',
        code: 'WIN_CMD_WRAPPER',
        message: `Direct "${shownCmd}" on Windows often fails in MCP GUI hosts or Node spawn; prefer "cmd" with ["/c", "${shownCmd}", ...].`
      });
    }
    if (path.isAbsolute(cmd)) {
      if (!fs.existsSync(cmd)) {
        findings.push({
          severity: 'error',
          code: 'COMMAND_NOT_FOUND',
          message: `Executable path does not exist: ${shownCmd}`
        });
      }
    } else if (/[\\/]/.test(cmd)) {
      findings.push({
        severity: 'warn',
        code: 'RELATIVE_COMMAND_PATH',
        message: `Relative command path "${shownCmd}" can fail in GUI MCP hosts with unpredictable working directories; prefer an absolute path.`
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
      if (UNSAFE_KEYS.has(k)) continue;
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

  if (typeof def.bearer_token === 'string' && def.bearer_token && !HEADER_REF_RE.test(def.bearer_token)) {
    findings.push({
      severity: 'warn',
      code: 'HARDCODED_SECRET',
      message: 'Literal "bearer_token" in config; use "bearer_token_env_var" instead.'
    });
  }

  const sanitizedHeaders = {};
  for (const headerField of ['headers', 'http_headers']) {
    const hdrObj = def[headerField];
    if (hdrObj && typeof hdrObj === 'object' && !Array.isArray(hdrObj)) {
      for (const [k, v] of Object.entries(hdrObj)) {
        if (UNSAFE_KEYS.has(k)) continue;
        if (v !== undefined && v !== null) sanitizedHeaders[k] = String(v);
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
  const rawRemote = remoteUrl ? remoteUrl.trim() : '';
  const rawCommand = def.command ? String(def.command) : '';
  const safeCommand = rawCommand ? redactSecretsInString(rawCommand) : rawRemote ? redactRemoteUrl(rawRemote) : '';
  // Codex sends a literal "bearer_token" as the Authorization header.
  const bearer = typeof def.bearer_token === 'string' ? def.bearer_token : '';
  if (bearer && !HEADER_REF_RE.test(bearer) && !Object.keys(sanitizedHeaders).some((k) => k.toLowerCase() === 'authorization')) {
    sanitizedHeaders.Authorization = `Bearer ${bearer}`;
  }

  const entry = {
    name,
    command: safeCommand,
    args: safeArgs,
    disabled,
    findings
  };

  const hidden = (key, value) => Object.defineProperty(entry, key, { value, enumerable: false, configurable: true });
  if (rawRemote) {
    hidden('_probeUrl', rawRemote);
    hidden('_hasCommand', Boolean(rawCommand.trim()));
    const envHeaders = def.env_http_headers;
    hidden(
      '_needsEnv',
      Boolean(def.bearer_token_env_var) ||
        HEADER_REF_RE.test(bearer) ||
        Boolean(envHeaders && typeof envHeaders === 'object' && Object.keys(envHeaders).length > 0) ||
        URL_REF_RE.test(rawRemote) ||
        Object.values(sanitizedHeaders).some((v) => HEADER_REF_RE.test(v))
    );
  }
  if (rawCommand && rawCommand !== safeCommand) hidden('_probeCommand', rawCommand);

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
      if (UNSAFE_KEYS.has(k)) continue;
      if (v !== undefined && v !== null) sanitizedEnv[k] = String(v);
    }
    // Keep env non-enumerable so JSON output never leaks secrets while --probe can forward it.
    Object.defineProperty(entry, '_probeEnv', {
      value: sanitizedEnv,
      enumerable: false,
      configurable: true
    });
  }

  if (Object.keys(sanitizedHeaders).length > 0) {
    // Keep remote headers non-enumerable so JSON output never leaks secrets while --probe-remote can forward them.
    Object.defineProperty(entry, '_probeHeaders', {
      value: sanitizedHeaders,
      enumerable: false,
      configurable: true
    });
  }

  return entry;
}

// Parser messages quote the file around the error, so only safe parts are reported.
function tomlErrorMessage(err) {
  const reason = String((err && err.message) || '').split('\n')[0];
  const safe = /^Invalid TOML document: [A-Za-z ,.:;-]+$/.test(reason) ? reason : 'Invalid TOML document';
  return Number.isInteger(err && err.line) ? `${safe} (line ${err.line}, column ${err.column})` : safe;
}

function jsonErrorMessage(err, text) {
  const found = /at position (\d+)/.exec(String((err && err.message) || ''));
  if (!found) return 'Invalid JSON syntax (file content not shown).';
  const line = text.slice(0, Number(found[1])).split('\n').length;
  return `Invalid JSON syntax near line ${line} (file content not shown).`;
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

  const isClaudeCode =
    options.clientId === 'claude-code' ||
    (!options.clientId && path.basename(filePath).toLowerCase() === '.claude.json');
  const raw = fs.readFileSync(filePath, 'utf8');
  const entries = [];
  const projectPaths = [];
  if (format === 'toml') {
    try {
      for (const [name, def] of Object.entries(parseTomlServers(raw))) {
        entries.push({ name, def });
      }
    } catch (err) {
      result.errors.push({ severity: 'error', code: 'TOML_PARSE_ERROR', message: tomlErrorMessage(err) });
      return result;
    }
  } else {
    const cleaned = stripJsonc(raw);
    const rootServers = {};
    try {
      const parsed = cleaned.trim() ? JSON.parse(cleaned) : {};
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        result.errors.push({ severity: 'error', code: 'INVALID_JSON_ROOT', message: 'JSON root must be an object.' });
        return result;
      }
      if (parsed.mcpServers && typeof parsed.mcpServers === 'object' && !Array.isArray(parsed.mcpServers)) {
        for (const [key, val] of Object.entries(parsed.mcpServers)) {
          if (!UNSAFE_KEYS.has(key)) rootServers[key] = val;
        }
      }
      if (parsed.servers && typeof parsed.servers === 'object' && !Array.isArray(parsed.servers)) {
        for (const [key, val] of Object.entries(parsed.servers)) {
          if (!UNSAFE_KEYS.has(key)) rootServers[key] = val;
        }
      }
      for (const [name, def] of Object.entries(rootServers)) {
        entries.push({ name, def });
      }
      if (isClaudeCode && parsed.projects && typeof parsed.projects === 'object' && !Array.isArray(parsed.projects)) {
        for (const [projPath, projCfg] of Object.entries(parsed.projects)) {
          if (UNSAFE_KEYS.has(projPath)) continue;
          if (!projCfg || typeof projCfg !== 'object' || Array.isArray(projCfg)) continue;
          projectPaths.push(projPath);
          if (!projCfg.mcpServers || typeof projCfg.mcpServers !== 'object' || Array.isArray(projCfg.mcpServers)) continue;
          const disabledSet = Array.isArray(projCfg.disabledMcpServers)
            ? new Set(projCfg.disabledMcpServers.filter((s) => typeof s === 'string'))
            : new Set();
          for (const [srvName, srvDef] of Object.entries(projCfg.mcpServers)) {
            if (UNSAFE_KEYS.has(srvName)) continue;
            entries.push({
              name: srvName,
              def: srvDef,
              projectPath: projPath,
              projectDisabled: disabledSet.has(srvName)
            });
          }
        }
      }
    } catch (err) {
      result.errors.push({ severity: 'error', code: 'JSON_PARSE_ERROR', message: jsonErrorMessage(err, cleaned) });
      return result;
    }
  }

  for (const item of entries) {
    const audited = auditServerEntry(item.name, item.def, platform);
    if (item.projectPath !== undefined) audited.projectPath = item.projectPath;
    if (item.projectDisabled) audited.disabled = true;
    result.servers.push(audited);
  }
  if (projectPaths.length > 0) {
    Object.defineProperty(result, '_projectPaths', {
      value: projectPaths,
      enumerable: false,
      configurable: true
    });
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
    .map((client) => {
      const audited = auditConfigFile(client.path, { format: client.format, platform: options.platform, clientId: client.id });
      const report = { id: client.id, name: client.name, ...audited };
      if (Array.isArray(audited._projectPaths)) {
        Object.defineProperty(report, '_projectPaths', {
          value: audited._projectPaths,
          enumerable: false,
          configurable: true
        });
      }
      return report;
    });
}

module.exports = {
  MAX_CONFIG_BYTES,
  KNOWN_CLIENT_IDS,
  defaultClients,
  estimateTokens,
  stripTomlComment,
  stripJsonc,
  parseTomlValue,
  parseTomlServers,
  redactSecretsInString,
  auditServerEntry,
  auditConfigFile,
  auditAllClients
};
