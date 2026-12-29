'use strict';

const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { version: PKG_VERSION } = require('../package.json');
const { estimateTokens, redactSecretsInString } = require('./audit.cjs');

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_REMOTE_RESPONSE_BYTES = 5 * 1024 * 1024;
const MAX_STDIO_OUTPUT_BYTES = 5 * 1024 * 1024;
// Initialize-based Streamable HTTP revision (the stateless 2026-07-28 revision is not supported yet).
const REMOTE_PROTOCOL_VERSION = '2025-03-26';

/**
 * Encodes a JSON-RPC message as NDJSON or Content-Length framed payload.
 * @param {object} obj
 * @param {boolean} useContentLength
 * @returns {string}
 */
function encodeJsonRpcMessage(obj, useContentLength = false) {
  const body = JSON.stringify(obj);
  if (useContentLength) {
    return `Content-Length: ${Buffer.byteLength(body, 'utf8')}\r\n\r\n${body}`;
  }
  return `${body}\n`;
}

/**
 * Extracts complete JSON-RPC messages from a stdout buffer supporting both
 * newline-delimited JSON and LSP-style Content-Length framing.
 * @param {Buffer} buf
 * @returns {{ messages: any[], rest: Buffer, sawContentLength: boolean }}
 */
function drainJsonRpcFramesWithMeta(buf) {
  const messages = [];
  let cursor = 0;
  let sawContentLength = false;

  while (cursor < buf.length) {
    while (cursor < buf.length && (buf[cursor] === 13 || buf[cursor] === 10 || buf[cursor] === 32 || buf[cursor] === 9)) {
      cursor += 1;
    }
    if (cursor >= buf.length) break;

    const slice = buf.subarray(cursor);
    if (slice.subarray(0, 15).toString('ascii').toLowerCase() === 'content-length:') {
      const headerEndCrlf = slice.indexOf('\r\n\r\n');
      const headerEndLf = slice.indexOf('\n\n');
      let headerEnd = -1;
      let sepLen = 0;
      if (headerEndCrlf !== -1 && (headerEndLf === -1 || headerEndCrlf < headerEndLf)) {
        headerEnd = headerEndCrlf;
        sepLen = 4;
      } else if (headerEndLf !== -1) {
        headerEnd = headerEndLf;
        sepLen = 2;
      }
      if (headerEnd === -1) break;

      const headerStr = slice.subarray(0, headerEnd).toString('ascii');
      const lenMatch = headerStr.match(/content-length:\s*(\d+)/i);
      if (!lenMatch) {
        cursor += headerEnd + sepLen;
        continue;
      }
      const bodyLen = Number(lenMatch[1]);
      const bodyStart = headerEnd + sepLen;
      if (slice.length < bodyStart + bodyLen) break;

      const bodyStr = slice.subarray(bodyStart, bodyStart + bodyLen).toString('utf8').trim();
      cursor += bodyStart + bodyLen;
      sawContentLength = true;
      try {
        messages.push(JSON.parse(bodyStr));
      } catch {}
      continue;
    }

    const nlIdx = slice.indexOf(10);
    if (nlIdx === -1) break;
    const line = slice.subarray(0, nlIdx).toString('utf8').trim();
    cursor += nlIdx + 1;
    if (!line) continue;
    try {
      messages.push(JSON.parse(line));
    } catch {}
  }

  return { messages, rest: buf.subarray(cursor), sawContentLength };
}

/**
 * Extracts complete JSON-RPC messages from a stdout buffer supporting both
 * newline-delimited JSON and LSP-style Content-Length framing.
 * @param {Buffer} buf
 * @returns {{ messages: any[], rest: Buffer }}
 */
function drainJsonRpcFrames(buf) {
  const { messages, rest } = drainJsonRpcFramesWithMeta(buf);
  return { messages, rest };
}

function buildToolStats(toolsList) {
  const tools = Array.isArray(toolsList) ? toolsList : [];
  const estimatedSchemaTokens = estimateTokens(tools);
  const toolBreakdown = tools
    .map((t) => ({ name: t.name, tokens: estimateTokens(t) }))
    .sort((a, b) => b.tokens - a.tokens);
  return {
    toolCount: tools.length,
    estimatedSchemaTokens,
    tools: toolBreakdown
  };
}

// Every form of a configured secret that a server could print back.
function collectConfigSecrets(env, args) {
  const secrets = new Set();
  const add = (value, minLength = 3) => {
    const text = String(value).trim();
    if (text.length < minLength || /^(?:true|false|production|development)$/i.test(text)) return;
    secrets.add(text);
    secrets.add(JSON.stringify(text).slice(1, -1));
    try {
      secrets.add(decodeURIComponent(text));
    } catch {}
  };
  const addEmbedded = (value) => {
    const text = String(value);
    for (const m of text.matchAll(/:\/\/[^\/\s:@]*:([^\/\s?#]+)@/g)) add(m[1]);
    for (const m of text.matchAll(/[?&#][^=&#\s]*(?:token|key|secret|pass|pwd|auth|sig)[^=&#\s]*=([^&#\s]+)/gi)) add(m[1]);
    for (const m of text.matchAll(/\bBearer\s+(\S+)/gi)) add(m[1]);
  };
  for (const [name, value] of Object.entries(env || {})) {
    add(value, /key|token|secret|pass|pwd|auth|cred/i.test(name) ? 3 : 6);
    addEmbedded(value);
  }
  for (const arg of args || []) addEmbedded(arg);
  return [...secrets].sort((a, b) => b.length - a.length);
}

// Configured secrets are removed from anything the server prints back.
function redactConfigSecrets(text, env, args) {
  let out = String(text || '');
  for (const secret of collectConfigSecrets(env, args)) out = out.split(secret).join('[REDACTED]');
  return redactSecretsInString(out);
}

// Node's spawn errors can quote env values, so only the error code is reported.
function spawnErrorText(err, command) {
  const code = (err && err.code) || 'UNKNOWN';
  if (code === 'ERR_INVALID_ARG_VALUE') {
    return 'Failed to start server (ERR_INVALID_ARG_VALUE): command, args or env hold an invalid value such as a null byte';
  }
  if (process.platform === 'win32' && code === 'EINVAL' && /\.(?:cmd|bat)$/i.test(String(command || ''))) {
    return 'spawn EINVAL (Windows .cmd/.bat shims cannot be spawned directly without "cmd" ["/c", ...])';
  }
  return `Failed to start server (spawn ${code})`;
}

// Servers started through wrappers leave grandchildren behind unless the whole tree is killed.
function killProcessTree(child) {
  if (!child.pid) return;
  if (process.platform === 'win32') {
    if (child.exitCode === null && child.signalCode === null) {
      const taskkill = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe');
      spawnSync(taskkill, ['/pid', String(child.pid), '/t', '/f'], { stdio: 'ignore', windowsHide: true, timeout: 5000 });
    }
  } else {
    try {
      process.kill(-child.pid, 'SIGKILL');
    } catch {}
  }
  try {
    child.kill();
  } catch {}
}

function runStdioAttempt({ command, args = [], env = {}, cwd, timeoutMs = 4000, useContentLength = false, mirrorFraming = false }) {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    let settled = false;
    let rawBuffer = Buffer.alloc(0);
    let stderr = '';
    let serverInfo = null;
    let capabilities = null;
    let sawContentLengthOutput = false;

    let child;
    let totalBytes = 0;
    try {
      child = spawn(command, args, {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: { ...process.env, ...env },
        ...(typeof cwd === 'string' && cwd ? { cwd } : {}),
        windowsHide: true,
        // Own process group on POSIX so the whole tree can be signalled.
        detached: process.platform !== 'win32'
      });
    } catch (err) {
      resolve({
        ok: false,
        error: spawnErrorText(err, command),
        sawContentLengthOutput,
        latencyMs: Date.now() - startedAt,
        stderr: ''
      });
      return;
    }

    const signals = process.platform === 'win32' ? [] : ['SIGINT', 'SIGTERM'];
    const onSignal = (signal) => {
      killProcessTree(child);
      signals.forEach((s) => process.removeListener(s, onSignal));
      process.kill(process.pid, signal);
    };
    signals.forEach((s) => process.on(s, onSignal));

    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signals.forEach((s) => process.removeListener(s, onSignal));
      const latencyMs = Date.now() - startedAt;
      // Kill before closing stdin, while the parent still anchors its process tree.
      killProcessTree(child);
      for (const stream of [child.stdin, child.stdout, child.stderr]) {
        if (stream) stream.destroy();
      }
      resolve({
        ...outcome,
        sawContentLengthOutput,
        latencyMs,
        stderr: redactConfigSecrets(stderr.trim(), env, args).slice(0, 500)
      });
    };

    const send = (payload) => {
      if (settled || !child.stdin.writable) return;
      try {
        child.stdin.write(encodeJsonRpcMessage(payload, useContentLength || (mirrorFraming && sawContentLengthOutput)));
      } catch {}
    };

    const timer = setTimeout(() => {
      finish({ ok: false, timedOut: true, error: `Probe timed out after ${timeoutMs}ms` });
    }, timeoutMs);

    child.stdin.on('error', () => {});

    child.on('error', (err) => {
      finish({ ok: false, error: spawnErrorText(err, command) });
    });

    child.on('exit', (code) => {
      if (!settled) {
        finish({ ok: false, earlyExit: true, error: `Server exited early with code ${code}` });
      }
    });

    child.stderr.on('data', (chunk) => {
      if (stderr.length < 8192) {
        stderr += chunk.toString('utf8');
      }
    });

    child.stdout.on('data', (chunk) => {
      if (settled) return;
      // A constant stream of lines can starve the timer, so the deadline is checked here too.
      if (Date.now() - startedAt >= timeoutMs) {
        finish({ ok: false, timedOut: true, error: `Probe timed out after ${timeoutMs}ms` });
        return;
      }
      totalBytes += chunk.length;
      if (totalBytes > MAX_STDIO_OUTPUT_BYTES) {
        finish({ ok: false, error: `Server sent over ${MAX_STDIO_OUTPUT_BYTES} bytes to stdout before finishing the handshake` });
        return;
      }
      rawBuffer = Buffer.concat([rawBuffer, chunk]);
      const { messages, rest, sawContentLength } = drainJsonRpcFramesWithMeta(rawBuffer);
      if (sawContentLength) sawContentLengthOutput = true;
      rawBuffer = rest;

      for (const msg of messages) {
        if (!msg || typeof msg !== 'object') continue;
        if (msg.id === 1 && msg.result) {
          serverInfo = msg.result.serverInfo || null;
          capabilities = msg.result.capabilities || null;
          send({ jsonrpc: '2.0', method: 'notifications/initialized' });
          send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
        } else if (msg.id === 2 && msg.result) {
          if (!Array.isArray(msg.result.tools)) {
            finish({
              ok: false,
              error: 'Server did not return a tools/list result'
            });
            return;
          }
          finish({
            ok: true,
            serverInfo,
            ...buildToolStats(msg.result.tools)
          });
        } else if (msg.error && msg.id === 2 && msg.error.code === -32601 && capabilities && !capabilities.tools) {
          finish({
            ok: true,
            serverInfo,
            toolCount: 0,
            estimatedSchemaTokens: 0,
            tools: [],
            note: 'Server does not advertise tools capability'
          });
        } else if (msg.error && (msg.id === 1 || msg.id === 2)) {
          finish({
            ok: false,
            rpcErrorCode: msg.error.code,
            error: redactConfigSecrets(msg.error.message || 'JSON-RPC error', env, args)
          });
        }
      }
    });

    send({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'mcp-doctor', version: PKG_VERSION }
      }
    });
  });
}

/**
 * Probes a stdio MCP server by sending initialize + tools/list over JSON-RPC 2.0.
 * Supports NDJSON and Content-Length framing (auto-retries with Content-Length when needed).
 * @param {{ command: string, args?: string[], env?: Record<string, string>, cwd?: string, timeoutMs?: number, framing?: 'auto' | 'ndjson' | 'content-length' }} options
 */
async function probeStdioServer({ command, args = [], env = {}, cwd, timeoutMs = 4000, framing = 'auto' }) {
  const effectiveTimeout = Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0 ? Number(timeoutMs) : 4000;
  const attempt = (options) =>
    runStdioAttempt({ command, args, env, cwd, timeoutMs: effectiveTimeout, ...options });
  const publicResult = (res) => {
    delete res.sawContentLengthOutput;
    delete res.earlyExit;
    delete res.rpcErrorCode;
    delete res.timedOut;
    return res;
  };

  if (framing === 'content-length') {
    return publicResult(await attempt({ useContentLength: true }));
  }

  // In auto mode, stdin mirrors Content-Length framing once the server uses it on stdout.
  const first = await attempt({ mirrorFraming: framing === 'auto' });
  if (framing === 'auto' && !first.ok) {
    const framingFailure = first.earlyExit || first.rpcErrorCode === -32700;
    let fallback = null;
    if (first.sawContentLengthOutput && (framingFailure || first.timedOut)) {
      // Server writes Content-Length frames but only reads newline-delimited JSON.
      fallback = {};
    } else if (framingFailure) {
      fallback = { useContentLength: true };
    }
    if (fallback) {
      const retry = await attempt(fallback);
      if (retry.ok) {
        retry.latencyMs += first.latencyMs;
        return publicResult(retry);
      }
    }
  }

  return publicResult(first);
}

function parseSseJsonRpcMessages(text) {
  const messages = [];
  const blocks = String(text || '').split(/\r?\n\r?\n/);
  for (const block of blocks) {
    const dataLines = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (dataLines.length === 0) continue;
    try {
      messages.push(JSON.parse(dataLines.join('\n')));
    } catch {}
  }
  return messages;
}

/**
 * Reads a response body with a size cap. For SSE, stops as soon as the reply to
 * `wantedId` arrives, because servers may keep the stream open afterwards.
 */
async function readRemoteBody(res, { sse, wantedId, signal }) {
  if (!res.body) return { text: '' };
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  let bytes = 0;
  let pending = '';
  for (;;) {
    if (signal && signal.aborted) {
      reader.cancel().catch(() => {});
      throw Object.assign(new Error('aborted'), { name: 'AbortError' });
    }
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > MAX_REMOTE_RESPONSE_BYTES) {
      reader.cancel().catch(() => {});
      return { text: '', tooLarge: true };
    }
    const chunk = decoder.decode(value, { stream: true });
    text += chunk;
    if (sse && wantedId !== undefined) {
      // Only parse events completed since the last chunk, so floods stay linear.
      pending += chunk;
      const events = pending.split(/\r?\n\r?\n/);
      pending = events.pop();
      if (events.length && parseSseJsonRpcMessages(events.join('\n\n')).some((m) => m && m.id === wantedId)) {
        reader.cancel().catch(() => {});
        break;
      }
    }
  }
  text += decoder.decode();
  return { text };
}

function sanitizeRequestHeaders(headers) {
  const out = {};
  if (headers && typeof headers === 'object' && !Array.isArray(headers)) {
    for (const [k, v] of Object.entries(headers)) {
      if (UNSAFE_KEYS.has(k) || v === undefined || v === null) continue;
      const lower = k.toLowerCase();
      if (lower === 'content-type' || lower === 'accept' || lower === 'content-length') continue;
      out[k] = String(v);
    }
  }
  out['content-type'] = 'application/json';
  out.accept = 'application/json, text/event-stream';
  return out;
}

// Server-supplied error text can echo tokens in any encoding, so only codes are reported.
function rpcErrorText(label, error) {
  const code = error && Number.isInteger(error.code) ? ` (code ${error.code})` : '';
  return `${label}${code}`;
}

/**
 * Probes a remote Streamable HTTP MCP endpoint via initialize + tools/list.
 * @param {{ url: string, headers?: Record<string, string>, timeoutMs?: number }} options
 */
async function probeRemoteServer({ url, headers = {}, timeoutMs = 4000 }) {
  const effectiveTimeout = Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0 ? Number(timeoutMs) : 4000;
  const startedAt = Date.now();

  let parsedUrl;
  try {
    parsedUrl = new URL(String(url || '').trim());
  } catch {
    return {
      ok: false,
      transport: 'http',
      error: 'Malformed remote URL',
      latencyMs: Date.now() - startedAt
    };
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    return {
      skipped: true,
      reason: 'unsupported-scheme',
      transport: parsedUrl.protocol.replace(/:$/, ''),
      latencyMs: Date.now() - startedAt
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), effectiveTimeout);
  let sessionId = null;
  let lastStatusCode = null;

  const baseHeaders = sanitizeRequestHeaders(headers);
  if (parsedUrl.username || parsedUrl.password) {
    const hasAuthHeader = Object.keys(baseHeaders).some((k) => k.toLowerCase() === 'authorization');
    if (!hasAuthHeader) {
      let u = parsedUrl.username;
      let p = parsedUrl.password;
      try {
        u = decodeURIComponent(u);
        p = decodeURIComponent(p);
      } catch {}
      baseHeaders.authorization = `Basic ${Buffer.from(`${u}:${p}`, 'utf8').toString('base64')}`;
    }
    parsedUrl.username = '';
    parsedUrl.password = '';
  }

  const rpcPost = async (payload) => {
    const reqHeaders = { ...baseHeaders };
    if (sessionId) reqHeaders['mcp-session-id'] = sessionId;

    const res = await fetch(parsedUrl.toString(), {
      method: 'POST',
      headers: reqHeaders,
      body: JSON.stringify(payload),
      // Never follow redirects: custom secret headers would reach the new host.
      redirect: 'manual',
      signal: controller.signal
    });
    lastStatusCode = res.status;
    const nextSession = res.headers.get('mcp-session-id');
    if (nextSession) sessionId = nextSession;

    const contentType = (res.headers.get('content-type') || '').toLowerCase();
    if (res.status === 202 || res.status === 204) {
      return { ok: true, status: res.status, message: null };
    }
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      if (res.body) res.body.cancel().catch(() => {});
      return {
        ok: false,
        status: res.status,
        error: `HTTP ${res.status}: redirect not followed; set "url" to the final endpoint`
      };
    }
    const sse = contentType.includes('text/event-stream');
    if (!res.ok) {
      // Error bodies can echo credentials, so they are never read or reported.
      if (res.body) res.body.cancel().catch(() => {});
      return { ok: false, status: res.status, error: `HTTP ${res.status}` };
    }
    const { text, tooLarge } = await readRemoteBody(res, { sse, wantedId: payload.id, signal: controller.signal });
    if (tooLarge) {
      return { ok: false, status: res.status, error: `Response exceeds ${MAX_REMOTE_RESPONSE_BYTES} bytes` };
    }

    if (sse) {
      const messages = parseSseJsonRpcMessages(text);
      const match =
        payload.id !== undefined
          ? messages.find((m) => m && typeof m === 'object' && m.id === payload.id)
          : messages[0];
      return { ok: true, status: res.status, message: match || null };
    }

    if (!text.trim()) {
      return { ok: true, status: res.status, message: null };
    }
    try {
      return { ok: true, status: res.status, message: JSON.parse(text) };
    } catch {
      return { ok: false, status: res.status, error: 'Invalid JSON response' };
    }
  };

  try {
    const initRes = await rpcPost({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: REMOTE_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: 'mcp-doctor', version: PKG_VERSION }
      }
    });

    if (!initRes.ok) {
      return {
        ok: false,
        transport: 'http',
        statusCode: initRes.status,
        error: initRes.error,
        latencyMs: Date.now() - startedAt
      };
    }

    const initMsg = initRes.message;
    if (!initMsg || typeof initMsg !== 'object') {
      return {
        ok: false,
        transport: 'http',
        statusCode: initRes.status,
        error: 'Empty initialize response from remote MCP server',
        latencyMs: Date.now() - startedAt
      };
    }
    if (initMsg.error) {
      return {
        ok: false,
        transport: 'http',
        statusCode: initRes.status,
        error: rpcErrorText('JSON-RPC initialize error', initMsg.error),
        latencyMs: Date.now() - startedAt
      };
    }

    if (!initMsg.result || typeof initMsg.result !== 'object') {
      return {
        ok: false,
        transport: 'http',
        statusCode: initRes.status,
        error: 'Endpoint did not return a JSON-RPC initialize result',
        latencyMs: Date.now() - startedAt
      };
    }

    const serverInfo = initMsg.result.serverInfo || null;
    const capabilities = initMsg.result.capabilities || null;
    const negotiated = initMsg.result.protocolVersion;
    if (typeof negotiated === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(negotiated)) {
      baseHeaders['mcp-protocol-version'] = negotiated;
    }

    await rpcPost({ jsonrpc: '2.0', method: 'notifications/initialized' }).catch(() => null);

    const toolsRes = await rpcPost({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
      params: {}
    });

    if (!toolsRes.ok) {
      return {
        ok: false,
        transport: 'http',
        statusCode: toolsRes.status,
        error: toolsRes.error,
        latencyMs: Date.now() - startedAt
      };
    }

    const toolsMsg = toolsRes.message;
    if (toolsMsg && toolsMsg.error && toolsMsg.error.code === -32601 && capabilities && !capabilities.tools) {
      return {
        ok: true,
        transport: 'http',
        statusCode: toolsRes.status,
        serverInfo,
        toolCount: 0,
        estimatedSchemaTokens: 0,
        tools: [],
        note: 'Server does not advertise tools capability',
        latencyMs: Date.now() - startedAt
      };
    }

    if (toolsMsg && toolsMsg.error) {
      return {
        ok: false,
        transport: 'http',
        statusCode: toolsRes.status,
        error: rpcErrorText('JSON-RPC tools/list error', toolsMsg.error),
        latencyMs: Date.now() - startedAt
      };
    }

    if (!toolsMsg || !toolsMsg.result || !Array.isArray(toolsMsg.result.tools)) {
      return {
        ok: false,
        transport: 'http',
        statusCode: toolsRes.status,
        error: 'Endpoint did not return a tools/list result',
        latencyMs: Date.now() - startedAt
      };
    }

    return {
      ok: true,
      transport: 'http',
      statusCode: toolsRes.status,
      serverInfo,
      ...buildToolStats(toolsMsg.result.tools),
      latencyMs: Date.now() - startedAt
    };
  } catch (err) {
    const isAbort = err && err.name === 'AbortError';
    const cause = err && err.cause && typeof err.cause.code === 'string' ? ` (${err.cause.code})` : '';
    return {
      ok: false,
      transport: 'http',
      ...(lastStatusCode ? { statusCode: lastStatusCode } : {}),
      error: isAbort
        ? `Remote probe timed out after ${effectiveTimeout}ms`
        : `Request failed${cause}: check the URL and header values`,
      latencyMs: Date.now() - startedAt
    };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = {
  encodeJsonRpcMessage,
  drainJsonRpcFrames,
  probeStdioServer,
  probeRemoteServer
};
