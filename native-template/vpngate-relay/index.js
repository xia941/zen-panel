#!/usr/bin/env node
'use strict';

/*
 * zen-node single-file deployment (generated)
 *
 * Template: vpngate-relay
 * Version:  2026.12.02.1
 *
 * Deploy:
 *   1) Put this file on the host as index.js
 *   2) Set PORT (platform-provided), NODE_TOKEN, optional PUBLIC_URL
 *   3) node index.js
 *
 * Public:
 *   GET /healthz              platform liveness
 *   GET /health               gateway health (run_id / egress_ip / stats)
 *   /v1/*                     OpenAI-compatible data plane (SSE passthrough)
 *   GET /                     tiny status page
 *
 * Management (Bearer NODE_TOKEN):
 *   GET  /_zen/node/v1/manifest
 *   GET  /_zen/node/v1/status
 *   GET  /_zen/node/v1/logs?tail=200
 *   POST /_zen/node/v1/start
 *   POST /_zen/node/v1/stop
 *   POST /_zen/node/v1/restart
 *   POST /_zen/node/v1/rotate
 *   POST /_zen/node/v1/apply
 *   POST /_zen/node/v1/update      self-update from base64 or https URL
 *   POST /_zen/node/v1/rollback    restore index.js.bak
 */

const http = require('http');
const https = require('https');
const net = require('net');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { Transform } = require('stream');
const { pipeline } = require('stream/promises');

// Keep idle socket buffers bounded; the default agent keeps up to 256 free
// sockets alive, which shows up as RSS on long-running small hosts.
http.globalAgent.maxSockets = 32;
http.globalAgent.maxFreeSockets = 4;
http.globalAgent.keepAliveMsecs = 1000;

const TEMPLATE = 'vpngate-relay';
const VERSION = '2026.12.02.1';
const DEFAULT_NODE_ID = 'vpngate-relay-1';
const DEFAULT_ALLOW_FALLBACK = true;
const DEFAULT_ASSETS_BASE = 'https://github.com/2061969365/zen-node-assets/releases/download/v2026.12.02';

// ---- config file ---------------------------------------------------------
// Many panels give you SFTP but no way to set environment variables. Read a
// plain `KEY=value` file so a token or a port can be configured by editing one
// file, no panel support required.
//
// Lookup order (first existing wins, values from it are applied):
//   ./.zen.env, ./.zen/config.env, $LOG_DIR/config.env
// Real environment variables always win over the file, so a panel that does
// support env vars keeps working and can still override.
function parseEnvFile(text) {
  const out = {};
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    // Strip an inline comment only when it is preceded by whitespace.
    val = val.replace(/\s+#.*$/, '');
    out[key] = val;
  }
  return out;
}

function loadEnvFile() {
  const bootLogDir = path.resolve(process.env.LOG_DIR || '.zen');
  const candidates = [
    // next to index.js -- works no matter where the process is started from
    path.join(process.cwd(), '.zen.env'),
    path.join(bootLogDir, 'config.env'),
    // the default state dir, for a host that keeps LOG_DIR untouched
    path.resolve('.zen', 'config.env'),
  ];
  // De-duplicate while preserving order, so a repeated candidate cannot hide a
  // later one.
  const seen = new Set();
  const unique = candidates.filter((f) => {
    const k = path.resolve(f);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  for (const file of unique) {
    try {
      if (!fs.existsSync(file)) continue;
      const parsed = parseEnvFile(fs.readFileSync(file, 'utf8'));
      let applied = 0;
      for (const [k, v] of Object.entries(parsed)) {
        if (process.env[k] != null && process.env[k] !== '') continue;
        process.env[k] = v;
        applied++;
      }
      return { file, applied, keys: Object.keys(parsed) };
    } catch {}
  }
  return null;
}

const ENV_FILE = loadEnvFile();

const env = process.env;
// PORT 是通用约定；Pterodactyl/KataBump 一类面板用 SERVER_PORT。
const PORT = Number(env.PORT || env.SERVER_PORT || env.P_SERVER_PORT || env.KATABUMP_PORT || 0);
if (!Number.isInteger(PORT) || PORT <= 0 || PORT > 65535) {
  console.error('PORT is required: set PORT or SERVER_PORT to the platform-provided port');
  process.exit(1);
}

const NODE_ID = env.NODE_ID || DEFAULT_NODE_ID;

function distinctPort(value, exclude) {
  let p = Number(value);
  if (!Number.isInteger(p) || p <= 0 || p > 65535) p = 18080;
  while (exclude.includes(p)) p = p >= 65000 ? p - 1 : p + 1;
  return p;
}

let ZEN_PORT = distinctPort(env.ZEN_PORT || 18081, [PORT]);
let EGRESS_PORT = distinctPort(env.EGRESS_PORT || 18080, [PORT, ZEN_PORT]);
const EGRESS_MODE = String(env.EGRESS_MODE || 'auto').toLowerCase() === 'direct' ? 'direct' : 'auto';
let ALLOW_DIRECT_FALLBACK = env.ALLOW_DIRECT_FALLBACK == null ? DEFAULT_ALLOW_FALLBACK : env.ALLOW_DIRECT_FALLBACK !== '0';
let MAX_RUN_SEC = Number(env.MAX_RUN_SEC || 0);
let PROBE_INTERVAL_SEC = Math.max(30, Number(env.PROBE_INTERVAL_SEC || 300));
const ROTATE_429_GRACE_SEC = Math.max(0, Number(env.ROTATE_429_GRACE_SEC == null ? 90 : env.ROTATE_429_GRACE_SEC));
const BOOT_PROBE_TRIES = Math.max(0, Number(env.BOOT_PROBE_TRIES == null ? 8 : env.BOOT_PROBE_TRIES));
const BOOT_PROBE_TIMEOUT_SEC = Math.max(10, Number(env.BOOT_PROBE_TIMEOUT_SEC || 60));
// Boot probing: a 429 means the free quota for this egress IP is gone, so it
// is worth rotating. Anything else (timeout / 5xx / socket error) is usually a
// cold gateway or a transient blip -- retry the same egress instead of burning
// a fresh WARP account on every attempt.
const BOOT_PROBE_ROTATE_MIN = Math.max(1, Number(env.BOOT_PROBE_ROTATE_MIN || 2));
const BOOT_PROBE_MAX_ROTATE = Math.max(0, Number(env.BOOT_PROBE_MAX_ROTATE == null ? 4 : env.BOOT_PROBE_MAX_ROTATE));
const BOOT_PROBE_RETRY_SEC = Math.max(0, Number(env.BOOT_PROBE_RETRY_SEC == null ? 2 : env.BOOT_PROBE_RETRY_SEC));
// How many times a 429 may be answered with a fresh gateway session before the
// egress is rotated. 429 is a per-session free-quota answer, so rotating first
// burned a 30-60s pool walk for a condition that a new session clears.
const BOOT_SESSION_RESETS = Math.max(0, Number(env.BOOT_SESSION_RESETS == null ? 3 : env.BOOT_SESSION_RESETS));
const HEARTBEAT_SEC = Math.max(0, Number(env.HEARTBEAT_SEC == null ? 300 : env.HEARTBEAT_SEC));
const PROBE_MODEL = String(env.PROBE_MODEL || 'deepseek-v4.1-flash-free');
// Automatic rotate policy. ROTATE_429_THRESHOLD=0 disables 429 rotation.
let ROTATE_429_THRESHOLD = Math.max(0, Number(env.ROTATE_429_THRESHOLD == null ? 1 : env.ROTATE_429_THRESHOLD));
let ROTATE_EGRESS_FAILS = Math.max(1, Number(env.ROTATE_EGRESS_FAILS || 3));
let ROTATE_INTERVAL_SEC = Math.max(0, Number(env.ROTATE_INTERVAL_SEC || 0));
const LOG_DIR = path.resolve(env.LOG_DIR || '.zen');
const ASSET_DIR = path.join(LOG_DIR, 'assets');
const SCRIPT_DIR = path.join(LOG_DIR, 'scripts');
const ASSETS_BASE_URL = String(env.ASSETS_BASE_URL || DEFAULT_ASSETS_BASE).replace(/\/+$/, '');
let ZEN_DIRECT_PATH = env.ZEN_DIRECT_PATH ? path.resolve(env.ZEN_DIRECT_PATH) : path.join(ASSET_DIR, 'zen-direct');
let SINGBOX_PATH = env.SINGBOX_PATH ? path.resolve(env.SINGBOX_PATH) : path.join(ASSET_DIR, 'sing-box');
const LOG_MAX_MB = Number(env.LOG_MAX_MB || 10);
const LOG_KEEP = Number(env.LOG_KEEP || 3);
const BOOT_ID = crypto.randomUUID();

// 固定默认管理口令，重启不变；多节点部署用 NODE_TOKEN 环境变量按节点覆盖。
const DEFAULT_NODE_TOKEN = '3f9a7c1e5b2d8460a1c9e7f3b5d28064e6a4c2f8d1b7e93a';
let NODE_TOKEN = String(env.NODE_TOKEN || DEFAULT_NODE_TOKEN).trim() || DEFAULT_NODE_TOKEN;
fs.mkdirSync(LOG_DIR, { recursive: true });
fs.writeFileSync(path.join(LOG_DIR, 'node-token'), NODE_TOKEN + '\n', { mode: 0o600 });

function resolvePublicUrl() {
  const clean = (v) => String(v || '').replace(/\/+$/, '');
  if (env.PUBLIC_URL) return clean(env.PUBLIC_URL);
  if (env.RENDER_EXTERNAL_URL) return clean(env.RENDER_EXTERNAL_URL);
  if (env.RAILWAY_PUBLIC_DOMAIN) return 'https://' + clean(env.RAILWAY_PUBLIC_DOMAIN).replace(/^https?:\/\//, '');
  if (env.KOYEB_PUBLIC_DOMAIN) return 'https://' + clean(env.KOYEB_PUBLIC_DOMAIN).replace(/^https?:\/\//, '');
  if (env.FLY_APP_NAME) return 'https://' + env.FLY_APP_NAME + '.fly.dev';
  if (env.ZEABUR_WEB_URL) return clean(env.ZEABUR_WEB_URL);
  return '';
}
let PUBLIC_URL = resolvePublicUrl();

// Host learning: a request that reaches us already carries the host the client
// used, so the public address does not need to be configured by hand. Only an
// explicit PUBLIC_URL wins over what we observe. Ignored for loopback and bare
// IPs, which describe the panel's internal plumbing rather than the node.
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '0.0.0.0', '::1', '[::1]']);
let learnedHost = '';

function hostFromRequest(req) {
  const raw = String(req.headers['x-forwarded-host'] || req.headers['host'] || '').split(',')[0].trim();
  if (!raw) return '';
  const host = raw.replace(/:\d+$/, '').toLowerCase();
  if (!host || LOOPBACK_HOSTS.has(host)) return '';
  if (/^[0-9.]+$/.test(host) || host.includes(':')) return ''; // bare IPv4/IPv6
  return host;
}

// Templates override this to republish links once the host is known.
let onPublicUrlLearned = null;

// Adopt the observed host unless the operator pinned PUBLIC_URL.
function learnHost(req) {
  if (env.PUBLIC_URL || !req) return;
  if (PUBLIC_URL) return;
  const host = hostFromRequest(req);
  if (!host || host === learnedHost) return;
  learnedHost = host;
  // Behind a TLS terminator the client spoke https even though we listen plain.
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  PUBLIC_URL = `${proto === 'https' || req.socket && req.socket.encrypted ? 'https' : 'http'}://${host}`;
  log(`public url learned from request: ${PUBLIC_URL}`);
  state.learnedPublicUrl = PUBLIC_URL;
  if (typeof onPublicUrlLearned === 'function') {
    try { onPublicUrlLearned(PUBLIC_URL); } catch (e) { log('public url hook failed:', e.message); }
  }
}


const LOG_FILE = path.join(LOG_DIR, 'node.log');
const ring = [];
let logBytes = 0;
let logOps = 0;

function redact(line) {
  let s = String(line);
  // Only redact tokens long enough not to shred every word in the log
  // (a 1-2 char token would otherwise rewrite most of the message).
  if (NODE_TOKEN && NODE_TOKEN.length >= 8) s = s.split(NODE_TOKEN).join('***');
  s = s.replace(/(Bearer\s+)[A-Za-z0-9._~+\/=-]+/gi, '$1***');
  s = s.replace(/(private_key|PrivateKey|privatekey)(["'\s:=]+)[^\s"',]+/g, '$1$2***');
  return s;
}

function rotateLog() {
  try {
    if (fs.statSync(LOG_FILE).size <= LOG_MAX_MB * 1024 * 1024) return;
    for (let i = LOG_KEEP - 1; i >= 1; i--) {
      const a = `${LOG_FILE}.${i}`;
      const b = `${LOG_FILE}.${i + 1}`;
      if (fs.existsSync(a)) fs.renameSync(a, b);
    }
    fs.renameSync(LOG_FILE, `${LOG_FILE}.1`);
  } catch {}
}

// 子进程日志（gateway/sing-box/wireproxy/命令输出）不受 node.log 轮转覆盖，
// 这里定期按大小截断并按天数清理，避免长期运行把磁盘写满。
const LOG_SWEEP_INTERVAL_SEC = Math.max(60, Number(env.LOG_SWEEP_INTERVAL_SEC || 600));
const LOG_CHILD_MAX_MB = Math.max(1, Number(env.LOG_CHILD_MAX_MB || LOG_MAX_MB));
const LOG_MAX_AGE_DAYS = Math.max(0, Number(env.LOG_MAX_AGE_DAYS || 7));
let lastLogSweepAt = 0;
let logSweepTimer = null;

function sweepLogs() {
  const maxBytes = LOG_CHILD_MAX_MB * 1024 * 1024;
  const maxAgeMs = LOG_MAX_AGE_DAYS * 86400000;
  let names;
  try { names = fs.readdirSync(LOG_DIR); } catch { return; }
  const now = Date.now();
  let trimmed = 0;
  let removed = 0;
  for (const name of names) {
    if (name === 'node.log' || !/\.log(\.\d+)?$/.test(name)) continue;
    const p = path.join(LOG_DIR, name);
    let st;
    try { st = fs.statSync(p); } catch { continue; }
    if (!st.isFile()) continue;
    if (maxAgeMs > 0 && now - st.mtimeMs > maxAgeMs) {
      try { fs.unlinkSync(p); removed++; } catch {}
      continue;
    }
    if (st.size <= maxBytes) continue;
    try {
      const keep = Math.min(st.size, 128 * 1024);
      const fd = fs.openSync(p, 'r');
      const buf = Buffer.alloc(keep);
      try { fs.readSync(fd, buf, 0, keep, st.size - keep); } finally { fs.closeSync(fd); }
      fs.writeFileSync(p, `--- truncated ${new Date().toISOString()} was=${st.size}B ---\n` + buf.toString('utf8'));
      trimmed++;
    } catch {
      try { fs.truncateSync(p, 0); trimmed++; } catch {}
    }
  }
  lastLogSweepAt = now;
  if (trimmed || removed) log(`logs swept: trimmed=${trimmed} removed=${removed}`);
}

function startLogSweeper() {
  if (logSweepTimer) return;
  sweepLogs();
  logSweepTimer = setInterval(sweepLogs, LOG_SWEEP_INTERVAL_SEC * 1000);
  if (logSweepTimer.unref) logSweepTimer.unref();
}

function log(...args) {
  const line = `${new Date().toISOString()} ${args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ')}`;
  const safe = redact(line);
  console.log(safe);
  ring.push(safe);
  if (ring.length > 200) ring.shift();
  try {
    fs.mkdirSync(LOG_DIR, { recursive: true });
    fs.appendFileSync(LOG_FILE, safe + '\n');
    logBytes += safe.length + 1;
    if (++logOps % 50 === 0 && logBytes > LOG_MAX_MB * 1024 * 1024) {
      logBytes = 0;
      rotateLog();
    }
  } catch {}
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// Use the core http/https modules instead of the global fetch (undici).
// undici costs ~5MB RSS and is only needed for a handful of asset downloads.
function openDownload(url, timeoutMs, redirects = 5) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? require('https') : http;
    const req = mod.request({
      protocol: u.protocol,
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: 'GET',
      headers: { 'user-agent': `zen-node/${VERSION}`, 'accept-encoding': 'identity' },
      timeout: timeoutMs,
    }, (res) => {
      const code = res.statusCode || 0;
      if (code >= 300 && code < 400 && res.headers.location && redirects > 0) {
        res.resume();
        let next;
        try { next = new URL(res.headers.location, url).toString(); } catch { reject(new Error(`bad redirect from ${url}`)); return; }
        resolve(openDownload(next, timeoutMs, redirects - 1));
        return;
      }
      if (code < 200 || code >= 300) {
        res.resume();
        reject(new Error(`GET ${url} -> ${code}`));
        return;
      }
      resolve(res);
    });
    req.on('timeout', () => req.destroy(new Error(`GET ${url} timeout`)));
    req.on('error', reject);
    req.end();
  });
}

async function fetchBuffer(url, timeoutMs = 180000) {
  const res = await openDownload(url, timeoutMs);
  const chunks = [];
  try {
    for await (const chunk of res) chunks.push(chunk);
  } catch (e) {
    res.destroy();
    throw e;
  }
  return Buffer.concat(chunks);
}

async function fetchText(url, timeoutMs = 30000) {
  return (await fetchBuffer(url, timeoutMs)).toString('utf8');
}

let checksums = null;
async function loadChecksums() {
  if (checksums) return checksums;
  try {
    const text = await fetchText(`${ASSETS_BASE_URL}/sha256sums.txt`, 30000);
    const map = {};
    for (const line of text.split(/\r?\n/)) {
      const m = line.trim().match(/^([0-9a-f]{64})\s+\*?(.+)$/i);
      if (m) map[m[2]] = m[1].toLowerCase();
    }
    checksums = map;
    log(`checksums loaded (${Object.keys(map).length})`);
  } catch (e) {
    log('checksums unavailable:', e.message);
    checksums = {};
  }
  return checksums;
}

function sha256File(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(file);
    stream.on('data', (c) => hash.update(c));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

async function downloadToFile(url, dest, want, executable) {
  const res = await openDownload(url, 600000);
  const tmp = `${dest}.part-${process.pid}-${Date.now()}`;
  const hash = crypto.createHash('sha256');
  const hasher = new Transform({
    transform(chunk, _enc, cb) {
      hash.update(chunk);
      cb(null, chunk);
    },
  });
  try {
    await pipeline(
      res,
      hasher,
      fs.createWriteStream(tmp, { mode: executable ? 0o755 : 0o644 }),
    );
    const got = hash.digest('hex');
    if (want && got !== want) {
      throw new Error(`checksum mismatch for ${path.basename(dest)}: got ${got} want ${want}`);
    }
    await fsp.rename(tmp, dest);
    if (executable) fs.chmodSync(dest, 0o755);
    return { bytes: fs.statSync(dest).size, sha: got };
  } catch (e) {
    try { await fsp.rm(tmp, { force: true }); } catch {}
    throw e;
  }
}

async function ensureAsset(name, url, executable, dir = ASSET_DIR) {
  const dest = path.join(dir, name);
  const sums = await loadChecksums();
  const want = sums[name];
  if (fs.existsSync(dest)) {
    if (!want) {
      if (executable) {
        try { fs.chmodSync(dest, 0o755); } catch {}
      }
      return dest;
    }
    const got = await sha256File(dest);
    if (got === want) {
      if (executable) {
        try { fs.chmodSync(dest, 0o755); } catch {}
      }
      return dest;
    }
    log(`asset ${name} checksum mismatch, redownloading`);
  }
  fs.mkdirSync(dir, { recursive: true });
  log(`downloading ${url}`);
  const { bytes, sha } = await downloadToFile(url, dest, want, executable);
  log(`asset ${name} ready (${bytes} bytes sha=${sha.slice(0, 12)})`);
  return dest;
}

function findZenDirect() {
  const candidates = [env.ZEN_DIRECT_PATH, path.resolve('zen-direct'), path.resolve('bin/zen-direct')].filter(Boolean);
  for (const c of candidates) {
    try { if (fs.existsSync(c) && fs.statSync(c).isFile()) return path.resolve(c); } catch {}
  }
  return '';
}

async function ensureZenDirect() {
  const local = findZenDirect();
  if (local) {
    try { fs.chmodSync(local, 0o755); } catch {}
    return local;
  }
  if (env.ZEN_DIRECT_URL) return ensureAsset('zen-direct', env.ZEN_DIRECT_URL, true);
  return ensureAsset('zen-direct', `${ASSETS_BASE_URL}/zen-direct`, true);
}

function runCommand(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    const logPath = opts.logFile || path.join(LOG_DIR, 'command.log');
    fs.mkdirSync(path.dirname(logPath), { recursive: true });
    const fd = fs.openSync(logPath, 'a');
    let p;
    try {
      p = spawn(cmd, args, {
        cwd: opts.cwd || LOG_DIR,
        env: opts.env || process.env,
        stdio: ['ignore', fd, fd],
      });
    } catch (e) {
      try { fs.closeSync(fd); } catch {}
      log(`command ${cmd} spawn failed: ${e.message}`);
      resolve(1);
      return;
    }
    try { fs.closeSync(fd); } catch {}
    let settled = false;
    const done = (code) => {
      if (settled) return;
      settled = true;
      resolve(code == null ? 1 : code);
    };
    let timer = null;
    if (opts.timeoutMs) {
      timer = setTimeout(() => {
        log(`command ${cmd} timeout after ${opts.timeoutMs}ms`);
        try { p.kill('SIGKILL'); } catch {}
      }, opts.timeoutMs);
    }
    p.on('exit', (code) => {
      if (timer) clearTimeout(timer);
      done(code);
    });
    p.on('error', (err) => {
      if (timer) clearTimeout(timer);
      log(`command ${cmd} error: ${err.message}`);
      done(1);
    });
  });
}

class Child {
  constructor(name, cmd, args, opts = {}) {
    this.name = name;
    this.cmd = cmd;
    this.args = args;
    this.opts = opts;
    this.proc = null;
    this.exited = false;
    this.exitInfo = null;
  }

  start() {
    if (this.proc) return;
    this.exited = false;
    this.exitInfo = null;
    const logPath = this.opts.logFile || path.join(LOG_DIR, `${this.name}.log`);
    fs.mkdirSync(path.dirname(logPath), { recursive: true });
    const fd = fs.openSync(logPath, 'a');
    try {
      this.proc = spawn(this.cmd, this.args, {
        cwd: this.opts.cwd || LOG_DIR,
        env: this.opts.env || process.env,
        stdio: ['ignore', fd, fd],
      });
    } catch (e) {
      try { fs.closeSync(fd); } catch {}
      log(`${this.name} spawn failed: ${e.message}`);
      this.exited = true;
      return;
    }
    try { fs.closeSync(fd); } catch {}
    this.proc.on('exit', (code, signal) => {
      this.exited = true;
      this.exitInfo = { code, signal };
      log(`${this.name} exited code=${code} signal=${signal}`);
    });
    this.proc.on('error', (err) => {
      this.exited = true;
      log(`${this.name} error: ${err.message}`);
    });
    log(`${this.name} started pid=${this.proc.pid}`);
  }

  async stop(timeoutMs = 10000) {
    if (!this.proc || this.exited) {
      this.proc = null;
      return;
    }
    const p = this.proc;
    try { p.kill('SIGTERM'); } catch {}
    const deadline = Date.now() + timeoutMs;
    while (!this.exited && Date.now() < deadline) await sleep(200);
    if (!this.exited) {
      try { p.kill('SIGKILL'); } catch {}
      await sleep(500);
    }
    this.proc = null;
  }

  get pid() {
    return this.proc && !this.exited ? this.proc.pid : 0;
  }

  get alive() {
    return !!this.proc && !this.exited;
  }
}

function httpGetJson(port, pathname, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: pathname, method: 'GET', timeout: timeoutMs }, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, json: data ? JSON.parse(data) : null, body: data });
        } catch {
          resolve({ status: res.statusCode, json: null, body: data });
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

function httpPostJson(port, pathname, body, timeoutMs = 60000) {
  return new Promise((resolve, reject) => {
    const data = Buffer.from(body);
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: pathname,
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': data.length,
        authorization: 'Bearer public',
        'user-agent': `zen-node/${VERSION}`,
      },
      timeout: timeoutMs,
    }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { text += c; });
      res.on('end', () => resolve({ status: res.statusCode, body: text }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end(data);
  });
}

async function probeChat() {
  const body = JSON.stringify({
    model: PROBE_MODEL,
    messages: [{ role: 'user', content: '只回复 ok' }],
    max_tokens: 8,
    stream: true,
  });
  return httpPostJson(ZEN_PORT, '/v1/chat/completions', body, BOOT_PROBE_TIMEOUT_SEC * 1000);
}

// An HTTP proxy needs CONNECT for https targets; sending an absolute
// https:// URL in a plain GET only ever works for http.
function proxyConnectTunnel(proxyPort, host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${host}:${port}`,
      headers: { Host: `${host}:${port}` },
      timeout: timeoutMs,
    });
    req.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`CONNECT ${res.statusCode}`));
        return;
      }
      resolve(socket);
    });
    req.on('timeout', () => req.destroy(new Error('connect timeout')));
    req.on('error', reject);
    req.end();
  });
}

function proxyHttpsGet(proxyPort, targetUrl, timeoutMs) {
  return proxyConnectTunnel(proxyPort, new URL(targetUrl).hostname, 443, timeoutMs)
    .then((socket) => new Promise((resolve, reject) => {
      const u = new URL(targetUrl);
      const req = https.request({
        host: u.hostname,
        port: 443,
        method: 'GET',
        path: u.pathname + (u.search || ''),
        headers: { Host: u.host, 'User-Agent': `zen-node/${VERSION}` },
        timeout: timeoutMs,
        // The tunnel is already established; reuse it instead of dialing out.
        createConnection: () => socket,
        agent: false,
      }, (res) => {
        let data = '';
        res.setEncoding('utf8');
        res.on('data', (c) => { data += c; });
        res.on('end', () => resolve({ status: res.statusCode, body: data }));
      });
      req.on('timeout', () => req.destroy(new Error('timeout')));
      req.on('error', reject);
      req.end();
    }));
}

function proxyHttpGet(proxyPort, targetUrl, timeoutMs = 10000) {
  if (String(targetUrl).startsWith('https://')) {
    return proxyHttpsGet(proxyPort, targetUrl, timeoutMs);
  }
  return new Promise((resolve, reject) => {
    const u = new URL(targetUrl);
    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'GET',
      path: targetUrl,
      headers: { Host: u.host, 'User-Agent': `zen-node/${VERSION}` },
      timeout: timeoutMs,
    }, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

function waitTcp(port, timeoutMs = 30000) {
  return new Promise((resolve) => {
    const deadline = Date.now() + timeoutMs;
    const tick = () => {
      const s = net.connect({ host: '127.0.0.1', port });
      s.once('connect', () => { s.destroy(); resolve(true); });
      s.once('error', () => {
        s.destroy();
        if (Date.now() < deadline) setTimeout(tick, 300);
        else resolve(false);
      });
    };
    tick();
  });
}

async function waitGatewayHealth(timeoutMs = 120000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await httpGetJson(ZEN_PORT, '/health', 3000);
      if (r.status === 200 && r.json && (r.json.run_id || r.json.egress_ip)) return r.json;
    } catch {}
    await sleep(1000);
  }
  return null;
}

const state = {
  phase: 'starting',
  startedAt: Date.now(),
  startedAtGateway: 0,
  lastError: '',
  gateway: null,
  singbox: null,
  gatewayHealth: null,
  egress: { type: TEMPLATE, state: 'stopped', lastCheck: '', ip: '' },
  runId: '',
  egressIp: '',
  up429: 0,
  up429Base: 0,
  lastRotateAt: 0,
  rotateInFlight: false,
  lastBootstrapAt: 0,
  lastEgressCheck: 0,
  updating: false,
  restarting: false,
};

let bootstrapInFlight = false;

async function startSingbox() {
  const cfg = path.join(LOG_DIR, 'sb.json');
  if (!fs.existsSync(cfg)) throw new Error('missing sb.json');
  if (state.singbox) {
    await state.singbox.stop();
    state.singbox = null;
  }
  state.singbox = new Child('sing-box', SINGBOX_PATH, ['run', '-c', cfg], {
    logFile: path.join(LOG_DIR, 'sing-box.log'),
    cwd: LOG_DIR,
    env: {
      ...process.env,
      NO_PROXY: '127.0.0.1,localhost',
      no_proxy: '127.0.0.1,localhost',
      GOMEMLIMIT: env.SINGBOX_GOMEMLIMIT || '64MiB',
      GOGC: env.SINGBOX_GOGC || '50',
    },
  });
  state.singbox.start();
}

async function stopEgress() {
  const sb = state.singbox;
  if (sb) {
    await sb.stop();
    if (state.singbox === sb) state.singbox = null;
  }
  if (!state.singbox) state.egress.state = 'stopped';
}

// Plain http is blocked by an increasing number of paths (CF, campus proxies,
// some VPN exits answer 502). Keep http first for speed, but the https variants
// are what actually decides on a restricted host.
const EGRESS_CHECK_URLS = [
  'http://api.ipify.org',
  'https://api.ipify.org',
  'http://icanhazip.com',
  'https://icanhazip.com',
  'http://checkip.amazonaws.com',
  'https://checkip.amazonaws.com',
  'https://ipinfo.io/ip',
  'http://ipinfo.io/ip',
];

// AAAA-only hosts: a 200 with an IPv6 body proves the tunnel really carries
// IPv6 instead of the shared IPv4 NAT pool.
const EGRESS_IPV6_URLS = [
  'http://ipv6.icanhazip.com/',
  'http://api6.ipify.org/',
];

let lastIpv6Probe = 0;

async function probeIpv6() {
  for (const url of EGRESS_IPV6_URLS) {
    try {
      const r = await proxyHttpGet(EGRESS_PORT, url, 6000);
      const ip = String(r.body || '').trim().split(/\s+/)[0];
      if (r.status === 200 && ip.includes(':') && /^[0-9a-f:]+$/i.test(ip)) {
        state.egress.ip6 = ip;
        return ip;
      }
    } catch {}
  }
  state.egress.ip6 = '';
  return '';
}

async function verifyEgress(timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  let last = 'no attempt';
  while (Date.now() < deadline) {
    for (const url of EGRESS_CHECK_URLS) {
      try {
        const r = await proxyHttpGet(EGRESS_PORT, url, 6000);
        const ip = String(r.body || '').trim().split(/\s+/)[0];
        if (r.status === 200 && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
          state.egress.ip = ip;
          state.egress.state = 'running';
          state.egress.lastCheck = new Date().toISOString();
          state.lastEgressCheck = Date.now();
          if (Date.now() - lastIpv6Probe > 600000) {
            lastIpv6Probe = Date.now();
            probeIpv6().catch(() => {});
          }
          return true;
        }
        last = `${url} status=${r.status} body=${String(r.body || '').slice(0, 40)}`;
      } catch (e) {
        last = `${url} ${e.message}`;
      }
    }
    await sleep(2000);
  }
  log(`egress check failed: ${last}`);
  state.egress.state = 'error';
  state.egress.lastCheck = new Date().toISOString();
  return false;
}

// Drop the stored gateway session so the next request registers a new one.
// opencode.ai's free quota is attached to the session, not the exit IP, which is
// why a 429 survived a full node rotation.
async function resetGatewaySession() {
  const p = path.join(LOG_DIR, 'shim_sessions.json');
  let count = 0;
  try {
    const raw = await fsp.readFile(p, 'utf8');
    const data = JSON.parse(raw);
    if (data && typeof data === 'object') {
      const ids = Object.values(data).map((v) => (v && v.ses) || '').filter(Boolean);
      count = ids.length;
      if (ids.length) {
        // Keep a record: a reused poisoned session must be diagnosable later.
        try {
          await fsp.appendFile(
            path.join(LOG_DIR, 'poison_archive.txt'),
            `# window ended ${new Date().toISOString()} (${ids.length} ids) [reset]\n${ids.join('\n')}\n`,
          );
        } catch {}
      }
    }
  } catch {}
  await fsp.writeFile(p, '{}');
  // The gateway keeps the session in memory, so restart it to force a re-register.
  if (state.gateway && !state.gateway.exited) {
    try { await state.gateway.stop(); } catch {}
    state.gateway = null;
    await sleep(500);
    startGateway(EGRESS_MODE === 'auto');
  }
  log(`gateway session reset (${count} dropped)`);
  return count;
}

function startGateway(useProxy) {
  try { fs.chmodSync(ZEN_DIRECT_PATH, 0o755); } catch {}
  const gatewayRunId = crypto.randomUUID();
  const gatewayEnv = {
    ...process.env,
    PORT: String(ZEN_PORT),
    LOG_FILE: path.join(LOG_DIR, 'gateway.log'),
    SHIM_SESSION_FILE: path.join(LOG_DIR, 'shim_sessions.json'),
    DIRECT_DIAG: '1',
    DIRECT_DEBUG: '0',
    DIRECT_CONCURRENCY: '16',
    DIRECT_FREELIMIT_COOLDOWN: '0',
    DIRECT_FRESH_PER_TURN: '0',
    ZEN_TLS: 'bun',
    ZEN_RUN_ID: gatewayRunId,
    GITHUB_RUN_ID: gatewayRunId,
    GITHUB_REPOSITORY: `node/${NODE_ID}`,
    DIRECT_SIDECAR: 'off',
    NO_PROXY: '127.0.0.1,localhost',
    no_proxy: '127.0.0.1,localhost',
  };
  for (const k of ['HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY', 'https_proxy', 'http_proxy', 'all_proxy']) {
    delete gatewayEnv[k];
  }
  if (useProxy) {
    gatewayEnv.HTTPS_PROXY = `http://127.0.0.1:${EGRESS_PORT}`;
    gatewayEnv.HTTP_PROXY = `http://127.0.0.1:${EGRESS_PORT}`;
    gatewayEnv.https_proxy = gatewayEnv.HTTPS_PROXY;
    gatewayEnv.http_proxy = gatewayEnv.HTTP_PROXY;
  }
  state.gateway = new Child('gateway', ZEN_DIRECT_PATH, [], {
    logFile: path.join(LOG_DIR, 'gateway.stdio.log'),
    cwd: LOG_DIR,
    env: gatewayEnv,
  });
  state.gateway.start();
  state.startedAtGateway = Date.now();
}

async function prepareAssets() {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  fs.mkdirSync(ASSET_DIR, { recursive: true });
  ZEN_DIRECT_PATH = await ensureZenDirect();
  if (EGRESS_MODE === 'auto') {
    SINGBOX_PATH = await ensureAsset('sing-box', `${ASSETS_BASE_URL}/sing-box`, true);
    await ensureTemplateAssets();
  }
}

async function startAll() {
  if (bootstrapInFlight) return;
  bootstrapInFlight = true;
  state.lastBootstrapAt = Date.now();
  state.phase = 'starting';
  state.lastError = '';
  try {
    if (state.gateway) {
      await state.gateway.stop();
      state.gateway = null;
    }
    await prepareAssets();
    let useProxy = false;
    if (EGRESS_MODE === 'auto') {
      try {
        await bootstrapEgress();
        useProxy = true;
      } catch (e) {
        state.lastError = e.message;
        log('egress failed:', e.message);
        if (!ALLOW_DIRECT_FALLBACK) {
          log('egress failed and direct fallback is disabled; not exposing the host IP');
          throw e;
        }
        log('falling back to direct egress (host IP; set ALLOW_DIRECT_FALLBACK=0 to forbid)');
        state.egressFallbackToDirect = true;
        await stopEgress();
      }
    }
    startGateway(useProxy);
    const health = await waitGatewayHealth(120000);
    if (!health) throw new Error('gateway health timeout');
    state.gatewayHealth = health;
    state.runId = health.run_id || '';
    state.egressIp = health.egress_ip || state.egress.ip || '';
    state.up429 = Number((health.stats && health.stats.up429) || 0);
    state.up429Base = state.up429;
    state.lastRotateAt = Date.now();
    if (useProxy && BOOT_PROBE_TRIES > 0) {
      let bootOk = false;
      let bootFails = 0;
      let bootRotations = 0;
      let sessionResets = 0;
      for (let attempt = 1; attempt <= BOOT_PROBE_TRIES; attempt++) {
        let r = null;
        try {
          r = await probeChat();
        } catch (e) {
          log(`boot probe #${attempt}/${BOOT_PROBE_TRIES} error: ${e.message}`);
        }
        const code = r ? r.status : 0;
        if (code === 200) {
          bootOk = true;
          log(`boot probe #${attempt}/${BOOT_PROBE_TRIES} -> 200`);
          break;
        }
        bootFails++;
        log(`boot probe #${attempt}/${BOOT_PROBE_TRIES} -> ${code} ${r ? r.body.slice(0, 160) : ''}`);
        if (attempt >= BOOT_PROBE_TRIES) break;
        // A 429 is a per-session free-quota answer, so the first reaction must
        // be a fresh session on the same exit -- not a 30-60s node rotation
        // that lands on an equally exhausted node. Only rotate once the session
        // retries are spent.
        if (code === 429 && typeof resetGatewaySession === 'function' && sessionResets < BOOT_SESSION_RESETS) {
          sessionResets++;
          log(`boot probe 429: resetting gateway session (${sessionResets}/${BOOT_SESSION_RESETS})`);
          try {
            await resetGatewaySession();
          } catch (e) {
            log('session reset failed:', (e && e.message) || String(e));
          }
          continue;
        }
        const canRotate = code === 429
          && bootFails >= BOOT_PROBE_ROTATE_MIN
          && bootRotations < BOOT_PROBE_MAX_ROTATE;
        if (!canRotate) {
          if (BOOT_PROBE_RETRY_SEC > 0) await sleep(BOOT_PROBE_RETRY_SEC * 1000);
          continue;
        }
        bootRotations++;
        bootFails = 0;
        log(`boot probe rotating egress (${bootRotations}/${BOOT_PROBE_MAX_ROTATE})`);
        try {
          await rotateEgress('429');
        } catch (e) {
          log('boot rotate failed:', e.message);
          await sleep(2000);
          continue;
        }
        if (state.gateway) await state.gateway.stop();
        startGateway(true);
        const h2 = await waitGatewayHealth(120000);
        if (!h2) throw new Error('gateway health timeout after boot rotate');
        state.gatewayHealth = h2;
        state.up429 = Number((h2.stats && h2.stats.up429) || 0);
        state.up429Base = state.up429;
        state.egressIp = h2.egress_ip || state.egress.ip || '';
        state.lastRotateAt = Date.now();
      }
      if (!bootOk) throw new Error(`boot chat probe failed after ${BOOT_PROBE_TRIES} tries`);
    }
    state.phase = 'running';
    log(`running template=${TEMPLATE} node=${NODE_ID} egress=${useProxy ? state.egress.ip : 'direct'} run=${state.runId}`);
  } catch (e) {
    state.phase = 'error';
    state.lastError = e.message;
    log('start failed:', e.message);
    throw e;
  } finally {
    bootstrapInFlight = false;
  }
}

async function stopAll() {
  state.phase = 'stopped';
  const gw = state.gateway;
  if (gw) {
    await gw.stop();
    if (state.gateway === gw) state.gateway = null;
  }
  await stopEgress();
  if (!state.gateway) state.gatewayHealth = null;
}

async function restartAll() {
  await stopAll();
  await startAll();
}

async function restartGatewayOnly() {
  const useProxy = EGRESS_MODE === 'auto' && state.egress.state === 'running';
  if (state.gateway) await state.gateway.stop();
  startGateway(useProxy);
  const health = await waitGatewayHealth(120000);
  if (health) {
    state.gatewayHealth = health;
    state.runId = health.run_id || state.runId;
    state.egressIp = health.egress_ip || state.egressIp;
  }
}

async function rotate(reason = 'manual') {
  if (state.rotateInFlight) return;
  state.rotateInFlight = true;
  try {
    log(`rotate start reason=${reason}`);
    if (EGRESS_MODE === 'auto') {
      await rotateEgress(reason);
      if (!(await verifyEgress(60000))) throw new Error('egress check after rotate failed');
    }
    if (state.gateway) await state.gateway.stop();
    startGateway(EGRESS_MODE === 'auto');
    const health = await waitGatewayHealth(120000);
    if (!health) throw new Error('gateway health after rotate timeout');
    state.gatewayHealth = health;
    state.runId = health.run_id || state.runId;
    state.egressIp = health.egress_ip || state.egress.ip || '';
    state.up429 = Number((health.stats && health.stats.up429) || 0);
    state.up429Base = state.up429;
    state.lastRotateAt = Date.now();
    log(`rotate done reason=${reason} egress=${state.egress.ip || state.egressIp}`);
  } catch (e) {
    state.lastError = e.message;
    log('rotate failed:', e.message);
  } finally {
    state.rotateInFlight = false;
  }
}

let watchdogTimer = null;
let gwFails = 0;
let egressFails = 0;

// Heartbeat: one line every HEARTBEAT_SEC so a silent log means a dead node
// rather than a healthy idle one. Cheap: no network, no child spawn.
let heartbeatTimer = null;
let lastHeartbeatAt = 0;
function heartbeatLine() {
  const now = Date.now();
  lastHeartbeatAt = now;
  const up = Math.round((now - state.startedAt) / 1000);
  const since = state.lastRotateAt ? Math.round((now - state.lastRotateAt) / 1000) : -1;
  log(`heartbeat phase=${state.phase} up=${up}s egress=${state.egress.ip || state.egressIp || 'none'}`
    + ` ip6=${state.egress.ip6 || 'none'} up429=${state.up429} lastRotate=${since < 0 ? 'never' : since + 's ago'}`);
}

function startHeartbeat() {
  if (heartbeatTimer || HEARTBEAT_SEC <= 0) return;
  // One line immediately so the log proves liveness from the very first second
  // instead of staying silent for the whole first interval.
  heartbeatLine();
  heartbeatTimer = setInterval(() => {
    if (Date.now() - lastHeartbeatAt < HEARTBEAT_SEC * 1000) return;
    heartbeatLine();
  }, Math.min(60000, HEARTBEAT_SEC * 1000));
  if (heartbeatTimer.unref) heartbeatTimer.unref();
}

function startWatchdog() {
  if (watchdogTimer) return;
  watchdogTimer = setInterval(async () => {
    if (state.rotateInFlight || bootstrapInFlight) return;
    if (state.phase === 'error' && Date.now() - state.lastBootstrapAt > 60000) {
      log('watchdog: retrying bootstrap after error');
      startAll().catch((e) => log('retry failed:', e.message));
      return;
    }
    if (state.phase !== 'running') return;

    const h = await httpGetJson(ZEN_PORT, '/health', 5000).catch(() => null);
    if (!h || h.status !== 200 || !h.json) {
      gwFails++;
      log(`watchdog: gateway health fail ${gwFails}/3`);
      if (gwFails >= 3) {
        gwFails = 0;
        await restartGatewayOnly();
      }
    } else {
      gwFails = 0;
      state.gatewayHealth = h.json;
      state.runId = h.json.run_id || state.runId;
      state.egressIp = h.json.egress_ip || state.egressIp;
      const up429 = Number((h.json.stats && h.json.stats.up429) || 0);
      state.up429 = up429;
      if (ROTATE_429_THRESHOLD > 0 && up429 - state.up429Base >= ROTATE_429_THRESHOLD) {
        const age = Date.now() - (state.startedAtGateway || 0);
        if (ROTATE_429_GRACE_SEC > 0 && age < ROTATE_429_GRACE_SEC * 1000) {
          state.up429Base = up429;
          log(`watchdog: ignoring 429 during ${ROTATE_429_GRACE_SEC}s startup grace (${up429})`);
        } else {
          log(`watchdog: up429 ${state.up429Base} -> ${up429} (threshold ${ROTATE_429_THRESHOLD}), rotating`);
          await rotate('429');
        }
      }
    }

    if (EGRESS_MODE === 'auto' && state.egress.state === 'running' && Date.now() - state.lastEgressCheck >= PROBE_INTERVAL_SEC * 1000) {
      const ok = await verifyEgress();
      if (!ok) {
        egressFails++;
        log(`watchdog: egress fail ${egressFails}/${ROTATE_EGRESS_FAILS}`);
        if (egressFails >= ROTATE_EGRESS_FAILS) {
          egressFails = 0;
          await rotate('egress');
        }
      } else {
        egressFails = 0;
      }
    }

    if (ROTATE_INTERVAL_SEC > 0 && state.lastRotateAt && Date.now() - state.lastRotateAt >= ROTATE_INTERVAL_SEC * 1000) {
      log(`watchdog: rotate interval ${ROTATE_INTERVAL_SEC}s reached, rotating`);
      await rotate('interval');
    }

    if (MAX_RUN_SEC > 0 && state.startedAtGateway && Date.now() - state.startedAtGateway > MAX_RUN_SEC * 1000) {
      log('watchdog: max run reached, rotating');
      await rotate('maxrun');
    }
  }, 15000);
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(body);
}

function authOk(req) {
  if (!NODE_TOKEN) return false;
  const h = String(req.headers['authorization'] || '');
  const t = String(req.headers['x-zen-node-token'] || '');
  const got = h.toLowerCase().startsWith('bearer ') ? h.slice(7).trim() : t;
  const a = Buffer.from(got);
  const b = Buffer.from(NODE_TOKEN);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function readJson(req, limit = 65536) {
  return new Promise((resolve) => {
    let data = '';
    let n = 0;
    req.on('data', (c) => {
      n += c.length;
      if (n > limit) {
        req.destroy();
        resolve(null);
        return;
      }
      data += c;
    });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch { resolve(null); }
    });
    req.on('error', () => resolve(null));
  });
}

function manifest() {
  return {
    apiVersion: '1',
    kind: 'zen-node',
    nodeId: NODE_ID,
    templateType: TEMPLATE,
    version: VERSION,
    publicUrl: PUBLIC_URL,
    capabilities: ['start', 'stop', 'restart', 'rotate', 'logs', 'update', 'rollback'],
    update: { protocol: '1', maxBytes: UPDATE_MAX_BYTES, restartModes: ['exec', 'exit', 'crash'] },
    healthPath: '/health',
    dataPath: '/v1',
  };
}

function readRssBytes(pid) {
  try {
    const statm = fs.readFileSync(`/proc/${pid}/statm`, 'utf8').trim().split(/\s+/);
    return Number(statm[1]) * 4096;
  } catch {
    return 0;
  }
}

function procSelfInfo() {
  const out = {};
  try {
    const s = fs.readFileSync('/proc/self/status', 'utf8');
    for (const line of s.split('\n')) {
      const m = line.match(/^(VmRSS|VmHWM|VmSize|RssAnon|RssFile|RssShmem|Threads):\s+(\d+)(?:\s+kB)?/);
      if (m) out[m[1]] = Number(m[2]) * (m[1] === 'Threads' ? 1 : 1024);
    }
  } catch {}
  try {
    const s = fs.readFileSync('/proc/self/smaps_rollup', 'utf8');
    for (const line of s.split('\n')) {
      const m = line.match(/^(Rss|Pss|Shared_Clean|Shared_Dirty|Private_Clean|Private_Dirty|Anonymous|Swap):\s+(\d+)\s+kB/);
      if (m) out[m[1]] = Number(m[2]) * 1024;
    }
  } catch {}
  try {
    for (const sp of require('v8').getHeapSpaceStatistics()) {
      if (sp.space_name === 'code_space') out.CodeSpace = sp.space_size;
    }
  } catch {}
  return out;
}

function memInfo() {
  const mu = process.memoryUsage();
  const children = {};
  for (const [name, child] of Object.entries({ gateway: state.gateway, egress: state.singbox })) {
    if (child && child.proc && child.proc.pid) children[name] = readRssBytes(child.proc.pid);
  }
  return {
    rssBytes: mu.rss,
    heapUsedBytes: mu.heapUsed,
    heapTotalBytes: mu.heapTotal,
    externalBytes: mu.external,
    node: process.version,
    proc: procSelfInfo(),
    children,
  };
}

async function status() {
  let gateway = null;
  try {
    const r = await httpGetJson(ZEN_PORT, '/health', 3000);
    if (r.status === 200) gateway = r.json;
  } catch {}
  return {
    state: state.phase,
    pid: state.gateway ? state.gateway.pid : 0,
    uptimeSec: Math.round((Date.now() - state.startedAt) / 1000),
    runId: state.runId || '',
    egressIp: state.egressIp || state.egress.ip || '',
    templateType: TEMPLATE,
    version: VERSION,
    lastError: state.lastError,
    rotate: {
      on429Threshold: ROTATE_429_THRESHOLD,
      egressFails: ROTATE_EGRESS_FAILS,
      intervalSec: ROTATE_INTERVAL_SEC,
      lastAt: state.lastRotateAt ? new Date(state.lastRotateAt).toISOString() : '',
    },
    logs: {
      lastSweepAt: lastLogSweepAt ? new Date(lastLogSweepAt).toISOString() : '',
      sweepIntervalSec: LOG_SWEEP_INTERVAL_SEC,
      childMaxMB: LOG_CHILD_MAX_MB,
      maxAgeDays: LOG_MAX_AGE_DAYS,
    },
    mem: memInfo(),
    gateway,
    config: {
      file: ENV_FILE ? ENV_FILE.file : '',
      keys: ENV_FILE ? ENV_FILE.keys : [],
      configEnvExists: fs.existsSync(path.join(LOG_DIR, 'config.env')),
    },
    egress: state.egress,
    egressFallbackToDirect: !!state.egressFallbackToDirect,
  };
}

async function handleControl(req, res, u) {
  if (!authOk(req)) {
    json(res, 401, { error: 'unauthorized' });
    return;
  }
  const p = u.pathname.slice('/_zen/node/v1'.length) || '/';
  try {
    if (state.updating && req.method === 'POST' && p !== '/update') {
      return json(res, 409, { error: 'update in progress' });
    }
    if (req.method === 'GET' && p === '/manifest') return json(res, 200, manifest());
    if (req.method === 'GET' && p === '/status') return json(res, 200, await status());
    if (req.method === 'GET' && p === '/logs') {
      const tail = Math.min(1000, Math.max(1, Number(u.searchParams.get('tail') || 200)));
      return json(res, 200, { lines: ring.slice(-tail) });
    }
    if (req.method === 'POST' && p === '/start') {
      if (state.phase === 'running' || state.phase === 'starting') return json(res, 409, { error: 'already running' });
      startAll().catch((e) => log('start error:', e.message));
      return json(res, 202, { ok: true });
    }
    if (req.method === 'POST' && p === '/stop') {
      stopAll().catch((e) => log('stop error:', e.message));
      return json(res, 202, { ok: true });
    }
    if (req.method === 'POST' && p === '/restart') {
      restartAll().catch((e) => log('restart error:', e.message));
      return json(res, 202, { ok: true });
    }
    if (req.method === 'POST' && p === '/rotate') {
      rotate('manual').catch((e) => log('rotate error:', e.message));
      return json(res, 202, { ok: true });
    }
    if (req.method === 'POST' && p === '/update') return handleUpdate(req, res);
    if (req.method === 'POST' && p === '/rollback') return handleRollback(req, res);
    if (req.method === 'POST' && p === '/apply') {
      const body = await readJson(req);
      if (!body || typeof body !== 'object') return json(res, 400, { error: 'bad json' });
      if (body.MAX_RUN_SEC != null) MAX_RUN_SEC = Number(body.MAX_RUN_SEC) || 0;
      if (body.PROBE_INTERVAL_SEC != null) PROBE_INTERVAL_SEC = Math.max(30, Number(body.PROBE_INTERVAL_SEC) || 300);
      if (body.ROTATE_429_THRESHOLD != null) ROTATE_429_THRESHOLD = Math.max(0, Number(body.ROTATE_429_THRESHOLD) || 0);
      if (body.ROTATE_EGRESS_FAILS != null) ROTATE_EGRESS_FAILS = Math.max(1, Number(body.ROTATE_EGRESS_FAILS) || 3);
      if (body.ROTATE_INTERVAL_SEC != null) ROTATE_INTERVAL_SEC = Math.max(0, Number(body.ROTATE_INTERVAL_SEC) || 0);
      if (body.ALLOW_DIRECT_FALLBACK != null) ALLOW_DIRECT_FALLBACK = !!body.ALLOW_DIRECT_FALLBACK;
      return json(res, 202, {
        ok: true,
        maxRunSec: MAX_RUN_SEC,
        probeIntervalSec: PROBE_INTERVAL_SEC,
        rotate429Threshold: ROTATE_429_THRESHOLD,
        rotateEgressFails: ROTATE_EGRESS_FAILS,
        rotateIntervalSec: ROTATE_INTERVAL_SEC,
        allowDirectFallback: ALLOW_DIRECT_FALLBACK,
      });
    }
    json(res, 404, { error: 'not found' });
  } catch (e) {
    json(res, 500, { error: e.message });
  }
}

function proxyToGateway(req, res, timeoutMs) {
  if (!state.gateway || !state.gateway.alive) {
    json(res, 503, { status: 'starting', error: 'gateway not ready' });
    return;
  }
  const headers = { ...req.headers };
  for (const h of ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade']) {
    delete headers[h];
  }
  headers.host = `127.0.0.1:${ZEN_PORT}`;
  const p = http.request({
    host: '127.0.0.1',
    port: ZEN_PORT,
    method: req.method,
    path: req.url,
    headers,
  }, (pr) => {
    const outHeaders = { ...pr.headers };
    for (const h of ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade']) {
      delete outHeaders[h];
    }
    res.writeHead(pr.statusCode || 502, outHeaders);
    pr.pipe(res);
  });
  p.on('error', (err) => {
    if (!res.headersSent) json(res, 502, { error: 'bad gateway', detail: err.message });
    else res.destroy();
  });
  if (timeoutMs > 0) p.setTimeout(timeoutMs, () => p.destroy(new Error('upstream timeout')));
  res.on('close', () => {
    if (!res.writableEnded) p.destroy();
  });
  req.pipe(p);
}

function statusPage(req, res) {
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  res.end(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>zen-node ${TEMPLATE}</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0b0d10;color:#e6edf3;margin:0;padding:32px}
main{max-width:760px;margin:0 auto}h1{font-size:22px;margin:0 0 8px}
p{color:#8b949e;margin:0 0 20px}code{color:#7ee787}
.row{display:flex;gap:12px;flex-wrap:wrap;padding:10px 0;border-bottom:1px solid #1e242b}
.k{color:#8b949e;min-width:140px}
</style></head><body><main>
<h1>zen-node · ${TEMPLATE}</h1>
<p>node <code>${NODE_ID}</code> · version <code>${VERSION}</code></p>
<div id="s">loading…</div>
<script>
async function tick(){
  const el=document.getElementById('s');
  try{
    const h=await fetch('/health',{cache:'no-store'});
    const j=await h.json().catch(()=>({}));
    el.innerHTML=
      '<div class="row"><span class="k">health</span><code>'+h.status+'</code></div>'+
      '<div class="row"><span class="k">run_id</span><code>'+(j.run_id||'')+'</code></div>'+
      '<div class="row"><span class="k">egress_ip</span><code>'+(j.egress_ip||'')+'</code></div>'+
      '<div class="row"><span class="k">uptime</span><code>'+(j.uptime_sec||0)+'s</code></div>'+
      '<div class="row"><span class="k">up429</span><code>'+((j.stats&&j.stats.up429)||0)+'</code></div>';
  }catch(e){el.textContent='health unavailable: '+e.message;}
}
tick();setInterval(tick,5000);
</script>
</main></body></html>`);
}

const server = http.createServer((req, res) => {
  learnHost(req);
  let u;
  try { u = new URL(req.url, 'http://localhost'); } catch { json(res, 400, { error: 'bad url' }); return; }
  if (u.pathname === '/healthz') {
    json(res, 200, { ok: true, state: state.phase });
    return;
  }
  if (u.pathname.startsWith('/_zen/node/v1/')) {
    handleControl(req, res, u);
    return;
  }
  if (u.pathname === '/') {
    statusPage(req, res);
    return;
  }
  if (u.pathname === '/health') {
    proxyToGateway(req, res, 5000);
    return;
  }
  if (u.pathname === '/v1' || u.pathname.startsWith('/v1/')) {
    proxyToGateway(req, res, 0);
    return;
  }
  json(res, 404, { error: 'not found' });
});
server.requestTimeout = 0;
server.headersTimeout = 65000;
server.keepAliveTimeout = 65000;

// Exit bookkeeping: panels kill the node with SIGINT/SIGTERM on every restart,
// and after a restart the reason is only visible in the old log (which the
// panel usually scrolls away). Record it so the NEXT boot can report why the
// previous process died instead of leaving a silent gap.
const EXIT_STATE_FILE = path.join(LOG_DIR, 'last-exit.json');
let shuttingDown = false;

function recordExit(signal, code) {
  try {
    fs.mkdirSync(LOG_DIR, { recursive: true });
    fs.writeFileSync(EXIT_STATE_FILE, JSON.stringify({
      signal: signal || '',
      code: code == null ? null : code,
      at: new Date().toISOString(),
      uptimeSec: Math.round((Date.now() - state.startedAt) / 1000),
      phase: state.phase,
      egress: state.egress.ip || state.egressIp || '',
    }, null, 2));
  } catch {}
}

function reportPreviousExit() {
  try {
    const prev = JSON.parse(fs.readFileSync(EXIT_STATE_FILE, 'utf8'));
    if (!prev || !prev.at) return;
    const how = prev.signal ? `signal=${prev.signal}` : `code=${prev.code}`;
    log(`previous exit: ${how} at ${prev.at} after ${prev.uptimeSec}s (phase=${prev.phase} egress=${prev.egress || 'none'})`);
  } catch {}
}

async function shutdown(signal) {
  if (shuttingDown) {
    log(`${signal} received while already shutting down`);
    return;
  }
  shuttingDown = true;
  log(`${signal} received, shutting down`);
  recordExit(signal, 0);
  try { await stopAll(); } catch {}
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}

// Some panels send SIGINT when the console websocket detaches, which would
// kill a perfectly healthy node and cost minutes of downtime. IGNORE_SIGINT=1
// keeps the node alive on SIGINT; SIGTERM always stops it.
const IGNORE_SIGINT = String(env.IGNORE_SIGINT || '') === '1';
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => {
  if (IGNORE_SIGINT) {
    log('SIGINT ignored (IGNORE_SIGINT=1); node keeps running');
    return;
  }
  shutdown('SIGINT');
});
// A normal shutdown already recorded the real signal; do not overwrite it.
process.on('exit', (code) => { if (!shuttingDown) recordExit('', code); });

reportPreviousExit();

server.listen(PORT, '0.0.0.0', () => {
  if (ENV_FILE) log(`config file: ${ENV_FILE.file} (${ENV_FILE.applied} value(s) applied from ${ENV_FILE.keys.length} key(s))`);
  log(`zen-node ${TEMPLATE} ${VERSION} node=${NODE_ID} listening on 0.0.0.0:${PORT} ports zen=${ZEN_PORT} egress=${EGRESS_PORT} mode=${EGRESS_MODE}`);
  if (!PUBLIC_URL) log('PUBLIC_URL not detected; set it for console node registration');
  startWatchdog();
  startLogSweeper();
  startHeartbeat();
  startAll().catch((e) => log('bootstrap failed:', e.message));
});

// Self-update: stage a new index.js, verify it, atomically replace, restart.
// Protocol (Bearer NODE_TOKEN):
//   POST /_zen/node/v1/update   {template,version,sha256,content|url,restart,restartMode}
//   POST /_zen/node/v1/rollback {restart}

const UPDATE_MAX_BYTES = 1024 * 1024;
const UPDATE_BODY_LIMIT = 2 * 1024 * 1024;

const SCRIPT_PATH = (() => {
  try {
    const p = process.argv[1];
    if (!p) return '';
    return fs.realpathSync(path.resolve(p));
  } catch {
    return '';
  }
})();

function updateRestartMode() {
  const explicit = String(env.ZEN_UPDATE_RESTART_MODE || '').toLowerCase();
  if (explicit === 'exec' || explicit === 'exit' || explicit === 'crash') return explicit;
  // Cloud hosts restart the service on a clean exit.
  if (env.RENDER || env.RAILWAY_ENVIRONMENT || env.KOYEB_APP || env.FLY_APP_NAME || env.ZEABUR) {
    return 'exit';
  }
  // Pterodactyl/KataBump only restarts a non-zero exit; spawning a child would
  // be killed when the panel stops the container, so use a controlled crash.
  if (env.SERVER_PORT || env.P_SERVER_PORT || env.KATABUMP_PORT) {
    return 'crash';
  }
  return 'exec';
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function reEscape(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function closeServer(timeoutMs) {
  return new Promise((resolve) => {
    let done = false;
    const fin = () => {
      if (done) return;
      done = true;
      resolve();
    };
    try { server.close(fin); } catch { fin(); }
    if (typeof server.closeAllConnections === 'function') {
      try { server.closeAllConnections(); } catch {}
    }
    setTimeout(fin, timeoutMs);
  });
}

async function checkScript(buf) {
  const tmp = `${SCRIPT_PATH}.check-${process.pid}.js`;
  await fsp.writeFile(tmp, buf, { mode: 0o755 });
  try {
    await new Promise((resolve, reject) => {
      const ch = spawn(process.execPath, ['--check', tmp], { stdio: ['ignore', 'ignore', 'pipe'] });
      let err = '';
      ch.stderr.setEncoding('utf8');
      ch.stderr.on('data', (c) => { err += c; });
      const timer = setTimeout(() => {
        try { ch.kill('SIGKILL'); } catch {}
        reject(new Error('syntax check timeout'));
      }, 10000);
      ch.on('error', (e) => { clearTimeout(timer); reject(e); });
      ch.on('exit', (code) => {
        clearTimeout(timer);
        if (code === 0) resolve();
        else reject(new Error('syntax check failed: ' + err.trim().slice(0, 300)));
      });
    });
  } finally {
    await fsp.unlink(tmp).catch(() => {});
  }
}

async function readUpdatePayload(body) {
  let buf;
  if (body.content != null) {
    const s = String(body.content).replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) {
      throw new Error('content is not valid base64');
    }
    buf = Buffer.from(s, 'base64');
  } else if (body.url) {
    let u;
    try { u = new URL(String(body.url)); } catch { throw new Error('bad url'); }
    const local = ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(u.hostname);
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) {
      throw new Error('update url must be https');
    }
    buf = await fetchBuffer(u.toString(), 15000);
  } else {
    throw new Error('content or url required');
  }
  if (buf.length < 1000 || buf.length > UPDATE_MAX_BYTES) {
    throw new Error(`update size ${buf.length} out of range`);
  }
  return buf;
}

function scheduleRestart(mode) {
  if (state.restarting) return;
  state.restarting = true;
  const timer = setTimeout(() => {
    doRestart(mode).catch((e) => {
      log('self-update restart failed:', e.message);
      state.restarting = false;
    });
  }, 300);
  timer.unref();
}

async function waitBootstrap(timeoutMs) {
  const deadline = Date.now() + (timeoutMs || 120000);
  while (bootstrapInFlight && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 250));
  }
}

async function doRestart(mode) {
  log(`self-update restart (${mode})`);
  await waitBootstrap(120000);
  try { await stopAll(); } catch {}
  await closeServer(mode === 'exec' ? 5000 : 3000);
  if (mode === 'exit') {
    process.exit(0);
  }
  if (mode === 'crash') {
    // Panel supervisors (Pterodactyl/KataBump) restart non-zero exits.
    process.exit(1);
  }
  const child = spawn(process.execPath, [SCRIPT_PATH], {
    detached: true,
    stdio: 'inherit',
    cwd: process.cwd(),
    env: process.env,
  });
  child.unref();
  setTimeout(() => process.exit(0), 200);
}

async function handleUpdate(req, res) {
  if (state.updating || state.restarting) return json(res, 409, { error: 'update already in progress' });
  if (!SCRIPT_PATH || !SCRIPT_PATH.endsWith('.js')) {
    return json(res, 409, { error: 'script path unavailable; start with node /path/to/index.js' });
  }
  const body = await readJson(req, UPDATE_BODY_LIMIT);
  if (!body || typeof body !== 'object') return json(res, 400, { error: 'bad json' });

  const targetVersion = String(body.version || '').trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(targetVersion)) {
    return json(res, 400, { error: 'bad version' });
  }
  if (body.template != null && String(body.template) !== TEMPLATE) {
    return json(res, 400, { error: `template mismatch: expected ${TEMPLATE}` });
  }
  const sha = String(body.sha256 || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha)) return json(res, 400, { error: 'bad sha256' });
  const restart = body.restart !== false;
  const requestedMode = String(body.restartMode || '').toLowerCase();
  if (requestedMode && requestedMode !== 'exec' && requestedMode !== 'exit' && requestedMode !== 'crash') {
    return json(res, 400, { error: 'restartMode must be exec, exit or crash' });
  }

  state.updating = true;
  try {
    const buf = await readUpdatePayload(body);
    const got = sha256Hex(buf);
    if (got !== sha) return json(res, 400, { error: `sha256 mismatch: got ${got}` });
    const text = buf.toString('utf8');
    if (!new RegExp(`const\\s+TEMPLATE\\s*=\\s*['"]${reEscape(TEMPLATE)}['"]`).test(text)) {
      return json(res, 400, { error: 'template marker mismatch' });
    }
    if (!new RegExp(`const\\s+VERSION\\s*=\\s*['"]${reEscape(targetVersion)}['"]`).test(text)) {
      return json(res, 400, { error: 'version marker mismatch' });
    }
    await checkScript(buf);

    const bak = `${SCRIPT_PATH}.bak`;
    const tmp = `${SCRIPT_PATH}.new`;
    await fsp.copyFile(SCRIPT_PATH, bak);
    await fsp.writeFile(tmp, buf, { mode: 0o755 });
    await fsp.chmod(tmp, 0o755).catch(() => {});
    try {
      await fsp.rename(tmp, SCRIPT_PATH);
    } catch {
      await fsp.unlink(SCRIPT_PATH).catch(() => {});
      await fsp.rename(tmp, SCRIPT_PATH);
    }

    const mode = requestedMode || updateRestartMode();
    log(`self-update staged ${VERSION} -> ${targetVersion} sha=${got.slice(0, 12)} restart=${restart ? mode : 'no'}`);
    json(res, restart ? 202 : 200, {
      ok: true,
      from: VERSION,
      to: targetVersion,
      sha256: got,
      restart,
      restartMode: restart ? mode : 'none',
    });
    if (restart) scheduleRestart(mode);
  } catch (e) {
    json(res, 400, { error: e.message });
  } finally {
    if (!state.restarting) state.updating = false;
  }
}

async function handleRollback(req, res) {
  if (state.updating || state.restarting) return json(res, 409, { error: 'update already in progress' });
  if (!SCRIPT_PATH || !SCRIPT_PATH.endsWith('.js')) {
    return json(res, 409, { error: 'script path unavailable' });
  }
  const bak = `${SCRIPT_PATH}.bak`;
  if (!fs.existsSync(bak)) return json(res, 404, { error: 'no backup' });
  const body = await readJson(req, 65536);
  const restart = !body || body.restart !== false;

  state.updating = true;
  try {
    const buf = await fsp.readFile(bak);
    await checkScript(buf);
    const tmp = `${SCRIPT_PATH}.new`;
    await fsp.writeFile(tmp, buf, { mode: 0o755 });
    await fsp.chmod(tmp, 0o755).catch(() => {});
    await fsp.rename(tmp, SCRIPT_PATH);
    const v = (buf.toString('utf8').match(/const\s+VERSION\s*=\s*['"]([^'"]+)['"]/) || [])[1] || '';
    log(`self-update rollback -> ${v || 'backup'} restart=${restart}`);
    json(res, restart ? 202 : 200, { ok: true, version: v, restart, restartMode: restart ? updateRestartMode() : 'none' });
    if (restart) scheduleRestart(updateRestartMode());
  } catch (e) {
    json(res, 400, { error: e.message });
  } finally {
    if (!state.restarting) state.updating = false;
  }
}


// ---- vpngate bootstrap -------------------------------------------------

const PYTHON_BIN = env.PYTHON_BIN || 'python3';
const VPNGATE_CSV_URL = env.VPNGATE_CSV_URL || 'https://www.vpngate.net/api/iphone/';
// Keep the published selector's budget. Shrinking it on panel hosts (4 workers
// instead of 20) meant phase two almost never reached a 200 node, so every
// reselect fell through to the "keep the first alive nodes" path and wrote
// known-429 nodes into the pool -- the node then booted straight into 429/502.
// Concurrency here costs processes, not the panel's own limits; override with
// VPNGATE_* if a host really cannot take it.
const VPNGATE_MAX_CANDIDATES = Math.max(1, Number(env.VPNGATE_MAX_CANDIDATES || 35));
const VPNGATE_CONCURRENCY = Math.max(1, Number(env.VPNGATE_CONCURRENCY || 20));
const VPNGATE_PHASE1_CONCURRENCY = Math.max(1, Number(env.VPNGATE_PHASE1_CONCURRENCY || 50));
const VPNGATE_KEEP_NODES = Math.max(1, Number(env.VPNGATE_KEEP_NODES || 3));
// Full pool refresh: re-download the CSV and re-probe every candidate, instead
// of only walking the previously verified list. 0 disables it.
const VPNGATE_REFRESH_SEC = Math.max(0, Number(env.VPNGATE_REFRESH_SEC == null ? 3600 : env.VPNGATE_REFRESH_SEC));
// Skip a refresh while the current node is this fresh and healthy, so a busy
// pool does not get torn down for nothing.
const VPNGATE_REFRESH_MIN_AGE_SEC = Math.max(0, Number(env.VPNGATE_REFRESH_MIN_AGE_SEC || 1800));
// Pool size below which a refresh is forced regardless of age.
const VPNGATE_REFRESH_MIN_POOL = Math.max(1, Number(env.VPNGATE_REFRESH_MIN_POOL || 1));

let vpngatePreflightDone = false;
let vpngateIdx = 0;
let vpngateBurned = new Set();

function vpngateKey(node) {
  return `${node.server}:${node.server_port}`;
}

function loadVpngateIdx() {
  for (const p of [path.join(LOG_DIR, 'vpngate.idx'), '/tmp/vpngate_current_idx.txt']) {
    try {
      const n = Number(fs.readFileSync(p, 'utf8').trim());
      if (Number.isInteger(n) && n >= 0) return n;
    } catch {}
  }
  return 0;
}

function saveVpngateIdx() {
  try { fs.writeFileSync(path.join(LOG_DIR, 'vpngate.idx'), String(vpngateIdx)); } catch {}
}

async function preflightVpngate() {
  if (vpngatePreflightDone) return;
  const py = await runCommand(PYTHON_BIN, ['--version'], {
    logFile: path.join(LOG_DIR, 'preflight.log'),
    timeoutMs: 10000,
  });
  if (py !== 0) throw new Error(`${PYTHON_BIN} is required for vpngate mode`);
  const curl = await runCommand('curl', ['--version'], {
    logFile: path.join(LOG_DIR, 'preflight.log'),
    timeoutMs: 10000,
  });
  if (curl !== 0) throw new Error('curl is required for vpngate mode');
  vpngatePreflightDone = true;
}

async function ensureTemplateAssets() {
  await ensureAsset('vpngate_to_singbox.py', `${ASSETS_BASE_URL}/vpngate_to_singbox.py`, false, SCRIPT_DIR);
  await ensureAsset('probe_and_select_vpngate.py', `${ASSETS_BASE_URL}/probe_and_select_vpngate.py`, false, SCRIPT_DIR);
}

async function applyVpngateDns(outPath) {
  try {
    const cfg = JSON.parse(await fsp.readFile(outPath, 'utf8'));
    const detour = (cfg.endpoints && cfg.endpoints[0] && cfg.endpoints[0].tag) || (cfg.route && cfg.route.final) || 'vpngate-active';
    cfg.dns = {
      servers: [{ type: 'https', tag: 'dns-remote', server: String(env.VPNGATE_DNS || '1.1.1.1'), detour }],
      final: 'dns-remote',
      strategy: 'prefer_ipv4',
    };
    await fsp.writeFile(outPath, JSON.stringify(cfg, null, 2));
  } catch (e) {
    log('vpngate dns inject failed:', e.message);
  }
}

// The selector hardcodes /tmp/verified_nodes.json. /tmp is wiped on container
// restart, which silently left the node with no pool to rotate through; move it
// next to the rest of the node state.
const VPNGATE_VERIFIED_PATH = path.join(LOG_DIR, 'verified_nodes.json');

async function runVpngateSelect() {
  await preflightVpngate();
  // Verify/fetch the selector every run. ensureTemplateAssets() existed but was
  // never called, so a host kept whatever copy it installed on day one -- a
  // fixed selector could never reach it.
  await ensureTemplateAssets();
  const csvPath = path.join(LOG_DIR, 'vpngate.csv');
  log('fetching VPNGate CSV');
  const csv = await fetchBuffer(VPNGATE_CSV_URL, 60000);
  await fsp.writeFile(csvPath, csv);
  log(`VPNGate CSV ${csv.length} bytes`);

  const outPath = path.join(LOG_DIR, 'sb.json');
  const args = [
    path.join(SCRIPT_DIR, 'probe_and_select_vpngate.py'),
    '--csv', csvPath,
    '--output', outPath,
    '--zen-bin', ZEN_DIRECT_PATH,
    '--singbox-bin', SINGBOX_PATH,
    '--concurrency', String(VPNGATE_CONCURRENCY),
    '--phase1-concurrency', String(VPNGATE_PHASE1_CONCURRENCY),
    '--max-candidates', String(VPNGATE_MAX_CANDIDATES),
    '--keep-nodes', String(VPNGATE_KEEP_NODES),
    '--mixed-port', String(EGRESS_PORT),
  ];
  log('selecting VPNGate nodes');
  const code = await runCommand(PYTHON_BIN, args, {
    cwd: SCRIPT_DIR,
    env: { ...process.env, PYTHONPATH: SCRIPT_DIR, PYTHONUNBUFFERED: '1' },
    logFile: path.join(LOG_DIR, 'vpngate-select.log'),
    timeoutMs: 15 * 60 * 1000,
  });
  if (code !== 0) {
    // The selector now refuses to emit a config when nothing passed the live
    // 200 probe (it used to write the same nodes it had just rejected, which
    // is where the boot-time 429 loop came from). Treat it as a retryable
    // condition with a clear message instead of a bare exit code.
    throw new Error(
      `vpngate select found no live node (exit ${code}); see ${path.join(LOG_DIR, 'vpngate-select.log')}`,
    );
  }
  if (!fs.existsSync(outPath)) throw new Error('vpngate select produced no sb.json');
  await applyVpngateDns(outPath);
  // The selector writes next to its --output (our LOG_DIR) and mirrors to /tmp.
  // Copy only if it landed in /tmp instead; never fail the boot over this.
  try {
    if (!fs.existsSync(VPNGATE_VERIFIED_PATH)) {
      await fsp.copyFile('/tmp/verified_nodes.json', VPNGATE_VERIFIED_PATH);
    }
  } catch (e) {
    log('verified nodes shadow copy skipped:', e.message);
  }
  if (!vpngatePoolSize()) log('warning: no verified nodes file; rotation will re-select on demand');
  vpngateBurned.clear();
  vpngateIdx = 0;
  saveVpngateIdx();
  log(`VPNGate nodes selected, idx=${vpngateIdx}`);
}

// Boot must not be decided by a single node. The selector's own probe uses the
// gateway, but a node can die between selection and startup; walking the
// verified pool costs seconds and avoids falling back to the host's real IP.
const VPNGATE_BOOT_TRIES = Math.max(1, Number(env.VPNGATE_BOOT_TRIES || 0) || VPNGATE_KEEP_NODES);

// A full select can legitimately fail: every candidate may be out of free
// quota at that moment. Retry with a wider pool rather than booting on a node
// the selector already rejected.
async function runVpngateSelectWithRetry(tries) {
  const n = Math.max(1, tries || 2);
  let lastErr = null;
  for (let i = 1; i <= n; i++) {
    try {
      await runVpngateSelect();
      return;
    } catch (e) {
      lastErr = e;
      log(`VPNGate select attempt ${i}/${n} failed: ${e.message}`);
      if (i < n) await sleep(10000);
    }
  }
  throw lastErr || new Error('vpngate select failed');
}

async function bootstrapEgress() {
  await runVpngateSelectWithRetry(2);
  await sleep(5000);
  let last = '';
  for (let attempt = 1; attempt <= VPNGATE_BOOT_TRIES; attempt++) {
    await startSingbox();
    if (!(await waitTcp(EGRESS_PORT, 30000))) {
      last = 'sing-box did not listen';
      log(`VPNGate boot try ${attempt}/${VPNGATE_BOOT_TRIES}: ${last}`);
      continue;
    }
    if (await verifyEgress(45000)) {
      if (attempt > 1) log(`VPNGate boot ok on try ${attempt} egress=${state.egress.ip || ''}`);
      return;
    }
    last = 'egress check failed';
    const moved = await rotateVpngate('egress');
    log(`VPNGate boot try ${attempt}/${VPNGATE_BOOT_TRIES}: ${last}, rotated=${moved}`);
    if (!moved) {
      // Pool exhausted: re-select rather than trying the same dead node again.
      log('VPNGate pool exhausted during boot, re-selecting');
      await runVpngateSelectWithRetry(2);
      await sleep(3000);
    }
  }
  throw new Error(`egress check failed after ${VPNGATE_BOOT_TRIES} tries (${last})`);
}


async function rotateVpngate(reason) {
  const verifiedPath = VPNGATE_VERIFIED_PATH;
  if (!fs.existsSync(verifiedPath)) return false;
  let nodes;
  try {
    nodes = JSON.parse(await fsp.readFile(verifiedPath, 'utf8'));
  } catch {
    return false;
  }
  if (!Array.isArray(nodes) || nodes.length === 0) return false;

  // Session retries are owned by the boot probe and the rotate path in core:
  // they reset the session first and only call us when that is exhausted. Doing
  // it here too meant two resets per 429 and a counter that never lined up.

  if (reason === '429' || reason === 'egress') {
    const cur = nodes[vpngateIdx % nodes.length];
    if (cur) vpngateBurned.add(vpngateKey(cur));
  }

  let next = -1;
  for (let step = 1; step <= nodes.length; step++) {
    const idx = (vpngateIdx + step) % nodes.length;
    if (!vpngateBurned.has(vpngateKey(nodes[idx]))) {
      next = idx;
      break;
    }
  }
  if (next < 0) {
    log(`VPNGate all ${nodes.length} verified nodes burned, re-selecting`);
    vpngateBurned.clear();
    return false;
  }

  vpngateIdx = next;
  saveVpngateIdx();
  const node = nodes[vpngateIdx];
  const endpoint = { ...node.endpoint, tag: 'vpngate-active' };

  // Patch the live config instead of writing a fresh one. Rebuilding it dropped
  // every inbound another block had injected (relay-vless, relay-tuic, cf-ws),
  // so each rotation silently took the relay and the tunnel down.
  const cfgPath = path.join(LOG_DIR, 'sb.json');
  let cfg = null;
  try {
    cfg = JSON.parse(await fsp.readFile(cfgPath, 'utf8'));
  } catch {
    cfg = null;
  }
  if (!cfg || typeof cfg !== 'object') {
    cfg = {
      log: { level: 'info' },
      outbounds: [{ type: 'direct', tag: 'direct' }],
      inbounds: [{ type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: EGRESS_PORT }],
    };
  }
  // Replace only the egress endpoint and the route that points at it.
  const keptEndpoints = (cfg.endpoints || []).filter((e) => e.tag !== 'vpngate-active');
  cfg.endpoints = [endpoint, ...keptEndpoints];
  cfg.dns = {
    servers: [{ type: 'https', tag: 'dns-remote', server: String(env.VPNGATE_DNS || '1.1.1.1'), detour: 'vpngate-active' }],
    final: 'dns-remote',
    strategy: 'prefer_ipv4',
  };
  if (!cfg.outbounds) cfg.outbounds = [{ type: 'direct', tag: 'direct' }];
  if (!cfg.inbounds) {
    cfg.inbounds = [{ type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: EGRESS_PORT }];
  }
  // Keep any route rules other blocks added; only move the final outbound.
  cfg.route = { ...(cfg.route || {}), final: 'vpngate-active' };
  // Leave every other block's rules alone. (An earlier version filtered out the
  // cf-ws rule here, which deleted exactly the routing that made the tunnel
  // work, and used String#includes on a value that may be an array.)
  const injectedInbounds = (cfg.inbounds || [])
    .map((i) => i.tag)
    .filter((t) => t && t !== 'mixed-in');
  await fsp.writeFile(cfgPath, JSON.stringify(cfg, null, 2));
  if (injectedInbounds.length) log(`VPNGate rotate preserved inbounds: ${injectedInbounds.join(',')}`);
  if (state.singbox) {
    await state.singbox.stop();
    state.singbox = null;
  }
  await sleep(2000);
  await startSingbox();
  // A listening port only proves sing-box came up, not that the exit can reach
  // the internet. Free VPNGate nodes die between selection and use all the
  // time, so a rotate that only checked the socket reported ok=true for a node
  // that could not carry a single request.
  if (!(await waitTcp(EGRESS_PORT, 30000))) {
    log(`VPNGate switched to #${vpngateIdx} ${vpngateKey(node)} reason=${reason || 'manual'} ok=false (port never opened)`);
    return false;
  }
  const live = await verifyEgress(20000).catch(() => false);
  if (!live) {
    log(`VPNGate node #${vpngateIdx} ${vpngateKey(node)} port open but egress dead`);
    // vpngateBurned holds node keys, not indices.
    vpngateBurned.add(vpngateKey(node));
    log(`VPNGate switched to #${vpngateIdx} ${vpngateKey(node)} reason=${reason || 'manual'} ok=false (no egress)`);
    return false;
  }
  log(`VPNGate switched to #${vpngateIdx} ${vpngateKey(node)} reason=${reason || 'manual'} ok=true egress=live`);
  return true;
}

// Scheduled full refresh: fetch a new CSV and re-test every candidate, rather
// than rotating inside an ageing pool. Failure never takes a working node down:
// the current sb.json is only replaced when the new run verified at least
// VPNGATE_REFRESH_MIN_POOL nodes.
let vpngateRefreshing = false;
let vpngateLastRefresh = 0;
let vpngateRefreshTimer = null;

function vpngatePoolSize() {
  try {
    const arr = JSON.parse(fs.readFileSync(VPNGATE_VERIFIED_PATH, 'utf8'));
    return Array.isArray(arr) ? arr.length : 0;
  } catch {
    return 0;
  }
}

async function refreshVpngatePool(reason) {
  if (vpngateRefreshing) return false;
  vpngateRefreshing = true;
  vpngateLastRefresh = Date.now();
  const started = Date.now();
  try {
    log(`VPNGate pool refresh start (reason=${reason || 'schedule'}) pool=${vpngatePoolSize()}`);
    const savedIdx = vpngateIdx;
    const savedBurned = new Set(vpngateBurned);
    // Keep the live config so a failed refresh cannot leave the node without an
    // egress.
    const cfgPath = path.join(LOG_DIR, 'sb.json');
    let backup = null;
    try { backup = await fsp.readFile(cfgPath, 'utf8'); } catch {}

    await runVpngateSelect();
    const pool = vpngatePoolSize();
    if (pool < VPNGATE_REFRESH_MIN_POOL) {
      log(`VPNGate refresh produced only ${pool} verified node(s), keeping the current pool`);
      if (backup != null) {
        try { await fsp.writeFile(cfgPath, backup); } catch {}
      }
      vpngateIdx = savedIdx;
      vpngateBurned = savedBurned;
      saveVpngateIdx();
      return false;
    }

    if (!(await verifyEgress(60000))) {
      log('VPNGate refresh: new pool failed the egress check, restoring the previous config');
      if (backup != null) {
        try { await fsp.writeFile(cfgPath, backup); } catch {}
        await applyVpngateDns(cfgPath);
      }
      vpngateIdx = savedIdx;
      vpngateBurned = savedBurned;
      saveVpngateIdx();
      if (state.singbox) {
        await state.singbox.stop();
        state.singbox = null;
      }
      await sleep(1000);
      await startSingbox();
      await waitTcp(EGRESS_PORT, 30000);
      return false;
    }

    state.lastRotateAt = Date.now();
    log(`VPNGate pool refreshed in ${Math.round((Date.now() - started) / 1000)}s pool=${pool} egress=${state.egress.ip || ''}`);
    await linksPut('vpngate', [
      `egress=${state.egress.ip || ''}`,
      `pool=${pool}`,
      `refreshed=${new Date().toISOString()}`,
      `nodes=${JSON.stringify((JSON.parse(await fsp.readFile(VPNGATE_VERIFIED_PATH, 'utf8')) || [])
        .map((n) => `${n.server}:${n.server_port}`))}`,
    ], 'vpngate verified pool').catch(() => {});
    return true;
  } catch (e) {
    log('VPNGate pool refresh failed:', e.message);
    return false;
  } finally {
    vpngateRefreshing = false;
  }
}

function startVpngateRefreshTimer() {
  if (VPNGATE_REFRESH_SEC <= 0 || vpngateRefreshTimer) return;
  vpngateLastRefresh = Date.now();
  vpngateRefreshTimer = setInterval(async () => {
    if (state.phase !== 'running') return;
    if (state.rotateInFlight || bootstrapInFlight) return;
    if (Date.now() - vpngateLastRefresh < VPNGATE_REFRESH_SEC * 1000) return;
    const age = state.lastRotateAt ? (Date.now() - state.lastRotateAt) / 1000 : Infinity;
    if (age < VPNGATE_REFRESH_MIN_AGE_SEC) {
      log(`VPNGate refresh deferred: current node only ${Math.round(age)}s old`);
      vpngateLastRefresh = Date.now();
      return;
    }
    await refreshVpngatePool('schedule');
  }, 60000);
  if (vpngateRefreshTimer.unref) vpngateRefreshTimer.unref();
  log(`VPNGate pool refresh every ${VPNGATE_REFRESH_SEC}s (min age ${VPNGATE_REFRESH_MIN_AGE_SEC}s)`);
}


async function rotateEgress(reason) {
  const ok = await rotateVpngate(reason);
  if (ok) return;
  log(`VPNGate pool exhausted (reason=${reason || 'manual'}), re-selecting fresh nodes`);
  vpngateBurned.clear();
  vpngateIdx = 0;
  await runVpngateSelect();
  await startSingbox();
  if (!(await waitTcp(EGRESS_PORT, 30000))) throw new Error('sing-box did not listen after reselect');
}

// ---- scheduled pool refresh wiring --------------------------------------

// Start the timer only after the first successful bootstrap, so a slow host is
// not asked to re-probe while it is still bringing the first pool up.
const _vpngateStartAll = startAll;
startAll = async function () {
  const r = await _vpngateStartAll();
  startVpngateRefreshTimer();
  return r;
};

const _vpngateHandleControl = handleControl;
handleControl = async function (req, res, u) {
  const p = u.pathname.slice('/_zen/node/v1'.length) || '/';
  if (p === '/vpngate' || p.startsWith('/vpngate/')) {
    if (!authOk(req)) return json(res, 401, { error: 'unauthorized' });
    if (req.method === 'POST' && p === '/vpngate/refresh') {
      json(res, 202, { refreshing: true, pool: vpngatePoolSize(), intervalSec: VPNGATE_REFRESH_SEC });
      refreshVpngatePool('manual').catch((e) => log('manual refresh failed:', e.message));
      return;
    }
    return json(res, 200, {
      pool: vpngatePoolSize(),
      index: vpngateIdx,
      burned: [...vpngateBurned].length,
      refreshing: vpngateRefreshing,
      intervalSec: VPNGATE_REFRESH_SEC,
      minAgeSec: VPNGATE_REFRESH_MIN_AGE_SEC,
      lastRefresh: vpngateLastRefresh ? new Date(vpngateLastRefresh).toISOString() : '',
      verifiedFile: VPNGATE_VERIFIED_PATH,
      egress: state.egress.ip || '',
    });
  }
  return _vpngateHandleControl(req, res, u);
};

const _vpngateStatus = status;
status = async function () {
  const s = await _vpngateStatus();
  s.vpngate = {
    pool: vpngatePoolSize(),
    index: vpngateIdx,
    burned: [...vpngateBurned].length,
    refreshing: vpngateRefreshing,
    intervalSec: VPNGATE_REFRESH_SEC,
    lastRefresh: vpngateLastRefresh ? new Date(vpngateLastRefresh).toISOString() : '',
  };
  return s;
};

'use strict';

// ---- link store ----------------------------------------------------------
// Client links used to live only in API responses. They now have a dedicated
// directory so they can be found over SFTP without guessing:
//
//   <LINKS_DIR>/relay.txt    vless-reality + tuic (vpngate-relay)
//   <LINKS_DIR>/cf.txt       vless-ws over cloudflared (vpngate-cf)
//   <LINKS_DIR>/tunnel.txt   public https origin for the node itself
//   <LINKS_DIR>/all.txt      every link from every provider, one per line
//
// LINKS_DIR defaults to <LOG_DIR>/links. The directory is separate from the
// log files on purpose: the log sweeper truncates *.log, and a link file must
// never be truncated.

const LINKS_DIR = path.resolve(env.LINKS_DIR || path.join(LOG_DIR, 'links'));
const LINKS_ALL_FILE = path.join(LINKS_DIR, 'all.txt');

// name -> { title, lines: string[], updatedAt }
const linkEntries = new Map();

function linksEnsureDir() {
  try {
    fs.mkdirSync(LINKS_DIR, { recursive: true, mode: 0o700 });
  } catch {}
}

function linksFileFor(name) {
  return path.join(LINKS_DIR, `${name}.txt`);
}

function linksRender(name) {
  const e = linkEntries.get(name);
  if (!e) return '';
  const head = [
    `# ${e.title || name}`,
    `# template ${TEMPLATE} version ${VERSION}`,
    `# updated ${e.updatedAt}`,
    '',
  ];
  return head.concat(e.lines, ['']).join('\n');
}

async function linksFlushAll() {
  const now = new Date().toISOString();
  const blocks = [];
  for (const [name, e] of linkEntries) {
    blocks.push(`## ${name} (${e.updatedAt})`, ...e.lines, '');
  }
  const all = [
    `# all client links`,
    `# template ${TEMPLATE} version ${VERSION}`,
    `# updated ${now}`,
    '',
  ].concat(blocks, ['']).join('\n');
  try {
    await fsp.writeFile(LINKS_ALL_FILE, all, { mode: 0o600 });
  } catch (e) {
    log('links all.txt write failed:', e.message);
  }
}

// Replace one provider's links. Called every time that provider's state settles,
// so the files always describe the live configuration and never a stale one.
async function linksPut(name, lines, title) {
  if (!name) return;
  const arr = (Array.isArray(lines) ? lines : [lines])
    .filter((l) => typeof l === 'string' && l.length > 0);
  linkEntries.set(name, {
    title: title || name,
    lines: arr,
    updatedAt: new Date().toISOString(),
  });
  linksEnsureDir();

// Ship a commented config template next to the links, so a panel without env
// var support has an obvious file to edit over SFTP.
async function writeConfigTemplate() {
  const file = path.join(LOG_DIR, 'config.env');
  try {
    if (fs.existsSync(file)) return;
    const body = [
      '# zen-node configuration',
      '#',
      '# This file is read at startup. A real environment variable with the same',
      '# name wins over a value here, so panels that do support env vars keep',
      '# working and can still override.',
      '#',
      '# Edit, then restart the node.',
      '',
      '# --- cloudflared tunnel (vpngate-cf / *-tunnel templates) ---',
      '# quick tunnel: leave everything commented, a random *.trycloudflare.com',
      '# hostname is issued automatically.',
      '# CF_DISABLE=1',
      '# named tunnel with your own hostname (dashboard-managed):',
      '# CF_TUNNEL_TOKEN=eyJhIjoi...',
      '# CF_HOSTNAME=node.example.com',
      '# second node on the SAME tunnel, egressing from this host:',
      '# CF_DIRECT_PATH=/direct',
      '# CF_SPLIT_PORT=18091',
      '# CF_DEMUX_PORT=18092',
      '',
      '# --- relay (vpngate-relay) ---',
      '# Both must be ports the panel actually forwards to this container.',
      '# node #1: egress through VPNGate',
      '# RELAY_TCP_PORT=23456',
      '# node #2: same credentials, egress direct from this host',
      '# RELAY_DIRECT_PORT=23458',
      '# RELAY_UDP_PORT=23457',
      '# Domain is learned from the first request; pin it only if needed.',
      '# RELAY_HOST=node.example.com',
      '# PUBLIC_URL=https://node.example.com',
      '',
      '# --- vpngate pool ---',
      '# VPNGATE_REFRESH_SEC=3600',
      '# VPNGATE_KEEP_NODES=3',
      '',
      '# --- misc ---',
      '# HEARTBEAT_SEC=300',
      '# ALLOW_DIRECT_FALLBACK=0',
      '',
    ].join('\n');
    await fsp.writeFile(file, body, { mode: 0o600 });
    log(`config template written to ${file}`);
  } catch (e) {
    log('config template write failed:', e.message);
  }
}

writeConfigTemplate().catch(() => {});
  try {
    await fsp.writeFile(linksFileFor(name), linksRender(name), { mode: 0o600 });
  } catch (e) {
    log(`links ${name}.txt write failed:`, e.message);
  }
  await linksFlushAll();
  for (const l of arr) log(l);
  log(`links updated: ${linksFileFor(name)}`);
}

async function linksRemove(name) {
  linkEntries.delete(name);
  try { await fsp.unlink(linksFileFor(name)); } catch {}
  await linksFlushAll();
}

// Every link currently known, as a flat list, for the management API and for
// the console to display without reading files.
function linksView() {
  const providers = {};
  const all = [];
  for (const [name, e] of linkEntries) {
    providers[name] = { title: e.title, updatedAt: e.updatedAt, lines: e.lines };
    all.push(...e.lines);
  }
  return {
    dir: LINKS_DIR,
    allFile: LINKS_ALL_FILE,
    files: [...linkEntries.keys()].map((n) => linksFileFor(n)),
    links: all,
    providers,
  };
}

linksEnsureDir();

// A node with no relay/tunnel still needs a file saying where it is, otherwise
// the directory looks broken instead of "nothing to publish here".
async function linksWriteBootstrap() {
  const base = PUBLIC_URL || '';
  const lines = base
    ? [`url=${base}`, `healthz=${base}/healthz`, `status=${base}/_zen/node/v1/status`]
    : [`# no public url: set PUBLIC_URL, or enable a tunnel template (CF_QUICK=1)`];
  await linksPut('node', lines, 'node public address');
}

// /links on the management API: the same data, without reading the filesystem.
handleControl = (function (orig) {
  return async function (req, res, u) {
    const p = u.pathname.slice('/_zen/node/v1'.length) || '/';
    if (p === '/links' || p.startsWith('/links/')) {
      if (!authOk(req)) return json(res, 401, { error: 'unauthorized' });
      if (req.method === 'POST' && p === '/links/refresh') {
        await linksWriteBootstrap();
      }
      return json(res, 200, linksView());
    }
    return orig(req, res, u);
  };
})(handleControl);

manifest = (function (orig) {
  return function () {
    const m = orig();
    if (!m.capabilities.includes('links')) m.capabilities.push('links');
    m.linksPath = '/_zen/node/v1/links';
    m.linksDir = LINKS_DIR;
    return m;
  };
})(manifest);

status = (function (orig) {
  return async function () {
    const s = await orig();
    s.links = { dir: LINKS_DIR, providers: [...linkEntries.keys()] };
    return s;
  };
})(status);

// The node address may only become known once a real request arrives.
onPublicUrlLearned = (function (prev) {
  return function (url) {
    linksPut('node', [
      `url=${url}`,
      `healthz=${url}/healthz`,
      `status=${url}/_zen/node/v1/status`,
      `manifest=${url}/_zen/node/v1/manifest`,
    ], 'node public address').catch((e) => log('links node update failed:', e.message));
    if (typeof prev === 'function') {
      try { prev(url); } catch (e) { log('public url hook failed:', e.message); }
    }
  };
})(onPublicUrlLearned);

startAll = (function (orig) {
  return async function () {
    // Publish the node's own address even when bootstrap fails: the links
    // directory must never be empty just because the egress is unhappy.
    await linksWriteBootstrap().catch((e) => log('links bootstrap failed:', e.message));
    return orig();
  };
})(startAll);

'use strict';

// ---- curl provisioning for hosts without curl -----------------------------
// The vpngate selection script shells out to `curl`. On minimal hosts (no
// curl in PATH) we fetch the static curl binary from the release and prepend
// its directory to PATH so every child (python probe script included) finds
// it. No-op when a working curl already exists.

let curlFixPromise = null;

function ensureCurlBin() {
  if (!curlFixPromise) {
    curlFixPromise = (async () => {
      const logFile = path.join(LOG_DIR, 'curl-fix.log');
      const probe = () => runCommand('curl', ['--version'], { logFile, timeoutMs: 8000 });
      if (String(env.CURL_FIX_FORCE || '') !== '1' && (await probe()) === 0) return true;
      log('curl missing; provisioning static curl from release');
      try {
        await ensureAsset('curl', `${ASSETS_BASE_URL}/curl`, true);
      } catch (e) {
        log('curl auto-provision failed:', e.message);
        return false;
      }
      process.env.PATH = `${ASSET_DIR}${path.delimiter}${process.env.PATH || ''}`;
      const ok = (await probe()) === 0;
      log(`curl auto-provision ${ok ? 'ok' : 'still broken'}`);
      return ok;
    })();
  }
  return curlFixPromise;
}

// Make sure curl exists before any template bootstrap (vpngate preflight
// hard-requires it). Idempotent: relay/cf blocks may also await it.
const _curlFixBootstrap = bootstrapEgress;
bootstrapEgress = async function () {
  await ensureCurlBin();
  return _curlFixBootstrap.apply(this, arguments);
};

'use strict';

// Standalone/inline dual-use: when inlined into index.js the core's `crypto`
// binding exists, but as a standalone module we need our own reference.
const _relayCrypto = typeof require === 'function' ? require('crypto') : globalThis.crypto;
// Relay support for the vpngate templates: TUIC + VLESS Reality inbounds on the
// existing sing-box instance. This file is inlined into the generated index.js,
// so it must not declare any binding that core.js already declares.

function relayInt(v) {
  const n = Number(v || 0);
  return Number.isInteger(n) && n > 0 && n < 65536 ? n : 0;
}

function relayBuildInbounds(o) {
  const out = [];
  // Two VLESS inbounds on two ports, same credentials, different egress:
  //   relay-vless  -> route.final (the VPNGate endpoint)
  //   relay-direct -> the 'direct' outbound (the host's own IP)
  // Serving both from one process means a client can switch egress by changing
  // only the port, and nothing in this path touches zen-direct.
  if (o.tcpPort) {
    out.push({
      type: 'vless',
      tag: 'relay-vless',
      listen: '0.0.0.0',
      listen_port: o.tcpPort,
      users: [{ uuid: o.uuid, flow: '' }],
      tls: {
        enabled: true,
        server_name: o.sni,
        reality: {
          enabled: true,
          handshake: { server: o.sni, server_port: 443 },
          private_key: o.privateKey,
          short_id: [o.shortId],
        },
      },
    });
  }
  if (o.directPort) {
    out.push({
      type: 'vless',
      tag: 'relay-direct',
      listen: '0.0.0.0',
      listen_port: o.directPort,
      users: [{ uuid: o.uuid, flow: '' }],
      tls: {
        enabled: true,
        server_name: o.sni,
        reality: {
          enabled: true,
          handshake: { server: o.sni, server_port: 443 },
          private_key: o.privateKey,
          short_id: [o.shortId],
        },
      },
    });
  }
  if (o.udpPort) {
    out.push({
      type: 'tuic',
      tag: 'relay-tuic',
      listen: '0.0.0.0',
      listen_port: o.udpPort,
      users: [{ uuid: o.uuid, password: o.tuicPassword }],
      congestion_control: 'bbr',
      auth_timeout: '3s',
      zero_rtt_handshake: false,
      heartbeat: '10s',
      tls: {
        enabled: true,
        server_name: o.tuicSni,
        alpn: ['h3'],
        certificate_path: o.certPath,
        key_path: o.keyPath,
      },
    });
  }
  return out;
}

function relayInject(cfg, o) {
  const tags = ['relay-vless', 'relay-tuic', 'relay-direct'];
  cfg.inbounds = (cfg.inbounds || []).filter((i) => !tags.includes(i.tag));
  const add = relayBuildInbounds(o);
  if (!add.length) return cfg;
  cfg.inbounds.push(...add);
  const added = add.map((i) => i.tag);
  cfg.route = cfg.route || {};
  const rules = (cfg.route.rules || []).filter((r) => {
    const ib = r.inbound;
    if (typeof ib === 'string') return !added.includes(ib);
    if (Array.isArray(ib)) return !ib.some((t) => added.includes(t));
    return true;
  });
  // Both VLESS inbounds refuse private destinations; only the direct one is
  // additionally pinned to the direct outbound.
  rules.unshift({ inbound: added, ip_is_private: true, action: 'reject' });
  if (added.includes('relay-direct')) {
    if (!(cfg.outbounds || []).some((o2) => o2.tag === 'direct')) {
      cfg.outbounds = [{ type: 'direct', tag: 'direct' }, ...(cfg.outbounds || [])];
    }
    rules.push({ inbound: ['relay-direct'], outbound: 'direct' });
  }
  cfg.route.rules = rules;
  return cfg;
}

// ---- minimal DER/X.509 self-signed cert generation (no openssl needed) ----

function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derSeq(...parts) {
  return derTlv(0x30, Buffer.concat(parts));
}

function derSet(...parts) {
  return derTlv(0x31, Buffer.concat(parts));
}

function derIntFromBuf(buf) {
  let b = Buffer.from(buf);
  while (b.length > 1 && b[0] === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b]);
  return derTlv(0x02, b);
}

function derOid(str) {
  const parts = str.split('.').map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (const p of parts.slice(2)) {
    const septets = [];
    let v = p;
    do {
      septets.unshift(v & 0x7f);
      v >>= 7;
    } while (v > 0);
    for (let i = 0; i < septets.length - 1; i++) septets[i] |= 0x80;
    out.push(...septets);
  }
  return derTlv(0x06, Buffer.from(out));
}

function derTime(d) {
  const p = (n) => String(n).padStart(2, '0');
  const s = `${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return derTlv(0x17, Buffer.from(s, 'ascii')); // UTCTime, valid through 2049
}

function derStr(tag, s) {
  return derTlv(tag, Buffer.from(s, 'utf8'));
}

function genSelfSignedCert(sni) {
  const { publicKey, privateKey } = _relayCrypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const sigAlg = derSeq(derOid('1.2.840.10045.4.3.2')); // ecdsa-with-SHA256
  const name = derSeq(derSet(derSeq(derOid('2.5.4.3'), derStr(0x0c, sni)))); // CN
  const now = Date.now();
  const validity = derSeq(derTime(new Date(now - 3600000)), derTime(new Date(now + 10 * 365 * 86400000)));
  const exts = [
    derSeq(derOid('2.5.29.19'), derTlv(0x01, Buffer.from([0xff])), derTlv(0x04, derSeq())), // basicConstraints CA:false
    derSeq(derOid('2.5.29.17'), derTlv(0x04, derSeq(derTlv(0x82, Buffer.from(sni))))), // SAN dNSName
  ];
  const tbs = derSeq(
    derTlv(0xa0, Buffer.from([0x02, 0x01, 0x02])), // [0] EXPLICIT v3
    derIntFromBuf(_relayCrypto.randomBytes(16)),
    sigAlg,
    name,
    validity,
    name,
    Buffer.from(spki),
    derTlv(0xa3, derSeq(...exts)), // [3] EXPLICIT extensions
  );
  const sig = _relayCrypto.sign('sha256', tbs, { key: privateKey, dsaEncoding: 'der' });
  const cert = derSeq(tbs, sigAlg, derTlv(0x03, Buffer.concat([Buffer.from([0x00]), sig])));
  const b64 = cert.toString('base64').replace(/(.{64})/g, '$1\n');
  return {
    certPem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
    keyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
  };
}

function createRelay(ctx) {
  const {
    fs, fsp, path, crypto, net, dgram, env, LOG_DIR, log, runCommand, state,
    SINGBOX_PATH, EGRESS_PORT, PORT, ZEN_PORT, PUBLIC_URL, startSingbox,
    getPublicUrl,
    TEMPLATE, VERSION, linksPut, linksFileFor, LINKS_DIR,
  } = ctx;

  const tcpPort = relayInt(env.RELAY_TCP_PORT);
  const udpPort = relayInt(env.RELAY_UDP_PORT);
  // Second VLESS node on its own port, egressing via the host's own IP.
  const directPort = relayInt(env.RELAY_DIRECT_PORT);
  const enabled = !!(tcpPort || udpPort || directPort);
  const sni = String(env.RELAY_SNI || 'www.microsoft.com');
  const tuicSni = String(env.RELAY_TUIC_SNI || sni);
  const credFile = path.join(LOG_DIR, 'relay.json');
  const certPath = path.join(LOG_DIR, 'relay-cert.pem');
  const keyPath = path.join(LOG_DIR, 'relay-key.pem');

  let creds = null;

  state.relay = { enabled, tcpPort, udpPort, directPort, error: '', egressFallback: false };

  function publicHost() {
    const explicit = String(env.RELAY_HOST || '').trim();
    if (explicit) return explicit;
    try {
      const h = new URL(typeof getPublicUrl === 'function' ? getPublicUrl() : PUBLIC_URL).hostname;
      // PUBLIC_URL may itself have been learned from a request, so this covers
      // the no-configuration case too.
      return h || '127.0.0.1';
    } catch {
      return '127.0.0.1';
    }
  }

  // Called by core once the public host is observed on a real request.
  function setPublicUrl() {
    persistLinks().catch(() => {});
  }

  function x25519PubFromSeed(b64url) {
    // Node refuses a private-only OKP JWK (key.x required), so go through PKCS8.
    const prefix = Buffer.from('302e020100300506032b656e04220420', 'hex');
    const pkcs8 = Buffer.concat([prefix, Buffer.from(b64url, 'base64url')]);
    const priv = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
    return crypto.createPublicKey(priv).export({ format: 'jwk' }).x;
  }

  async function genKeypair() {
    const logFile = path.join(LOG_DIR, 'relay-keygen.log');
    try {
      try { fs.unlinkSync(logFile); } catch {}
      const code = await runCommand(SINGBOX_PATH, ['generate', 'reality-keypair'], { logFile, timeoutMs: 15000 });
      if (code === 0) {
        const txt = await fsp.readFile(logFile, 'utf8');
        const priv = (txt.match(/PrivateKey:\s*(\S+)/i) || [])[1];
        const pub = (txt.match(/PublicKey:\s*(\S+)/i) || [])[1];
        if (priv && pub) return { privateKey: priv, publicKey: pub };
      }
    } catch {}
    const kp = crypto.generateKeyPairSync('x25519');
    return {
      privateKey: kp.privateKey.export({ format: 'jwk' }).d,
      publicKey: kp.publicKey.export({ format: 'jwk' }).x,
    };
  }

  async function loadCreds() {
    let disk = {};
    try {
      disk = JSON.parse(await fsp.readFile(credFile, 'utf8'));
    } catch {}
    let privateKey = String(env.RELAY_REALITY_PRIVATE_KEY || disk.privateKey || '');
    let publicKey = String(disk.publicKey || '');
    if (!privateKey) {
      const kp = await genKeypair();
      privateKey = kp.privateKey;
      publicKey = kp.publicKey;
    } else if (!publicKey) {
      try {
        publicKey = x25519PubFromSeed(privateKey);
      } catch {
        const kp = await genKeypair();
        privateKey = kp.privateKey;
        publicKey = kp.publicKey;
      }
    }
    creds = {
      uuid: String(env.RELAY_UUID || disk.uuid || crypto.randomUUID()),
      tuicPassword: String(env.RELAY_TUIC_PASSWORD || disk.tuicPassword || crypto.randomBytes(18).toString('base64url')),
      shortId: String(env.RELAY_SHORT_ID || disk.shortId || crypto.randomBytes(8).toString('hex')),
      privateKey,
      publicKey,
      createdAt: disk.createdAt || new Date().toISOString(),
    };
    await fsp.mkdir(path.dirname(credFile), { recursive: true });
    await atomicWrite(credFile, JSON.stringify(creds, null, 2), 0o600);
    return creds;
  }

  function certPaths() {
    const ec = String(env.RELAY_TUIC_CERT || '').trim();
    const ek = String(env.RELAY_TUIC_KEY || '').trim();
    if (ec && ek && fs.existsSync(ec) && fs.existsSync(ek)) return { cert: ec, key: ek };
    return { cert: certPath, key: keyPath };
  }

  async function ensureCert() {
    const p = certPaths();
    if (p.cert !== certPath) return true;
    if (fs.existsSync(p.cert) && fs.existsSync(p.key)) return true;
    try {
      const { certPem, keyPem } = genSelfSignedCert(tuicSni);
      await fsp.mkdir(path.dirname(certPath), { recursive: true });
      await atomicWrite(p.cert, certPem);
      await atomicWrite(p.key, keyPem);
      return true;
    } catch (e) {
      log('tuic cert generation failed:', e.message);
      return false;
    }
  }

  function canBindTcp(port) {
    return new Promise((resolve) => {
      const s = net.createServer();
      s.once('error', () => resolve(false));
      s.listen(port, '0.0.0.0', () => s.close(() => resolve(true)));
    });
  }

  function canBindUdp(port) {
    return new Promise((resolve) => {
      const s = dgram.createSocket('udp4');
      s.once('error', () => {
        try { s.close(); } catch {}
        resolve(false);
      });
      s.bind(port, '0.0.0.0', () => s.close(() => resolve(true)));
    });
  }

  async function probeTools() {
    if (state.tools) return state.tools;
    if (typeof ensureCurlBin === 'function') await ensureCurlBin(); // self-provision on hosts without curl
    const tools = {};
    for (const [name, args] of [['python3', ['--version']], ['curl', ['--version']]]) {
      tools[name] = (await runCommand(name, args, {
        logFile: path.join(LOG_DIR, 'relay-tools.log'),
        timeoutMs: 8000,
      })) === 0;
    }
    state.tools = tools;
    return tools;
  }

  async function atomicWrite(p, data, mode) {
    const tmp = `${p}.tmp`;
    await fsp.writeFile(tmp, data, mode ? { mode } : undefined);
    await fsp.rename(tmp, p);
  }

  // Publish links independently of the sing-box config. This runs at boot even
  // when the egress never comes up, so relay.txt always exists.
  async function publishLinks() {
    if (!enabled) {
      await linksPut('relay', [
        '# relay disabled: set RELAY_TCP_PORT / RELAY_DIRECT_PORT / RELAY_UDP_PORT',
        '[vless-reality] disabled',
        '[vless-direct] disabled',
        '[tuic] disabled',
      ], 'relay client links (vless-reality, tuic)');
      return;
    }
    try {
      await fsp.mkdir(LOG_DIR, { recursive: true });
      await loadCreds();
      // TUIC pins the self-signed cert by sha256, so the cert must exist before
      // the link is published or the fingerprint line would be missing.
      if (udpPort) await ensureCert();
      await persistLinks();
    } catch (e) {
      log('relay links publish failed:', e.message);
      await linksPut('relay', [
        `# links unavailable: ${e.message}`,
        '[vless-reality] pending',
        '[vless-direct] pending',
        '[tuic] pending',
      ], 'relay client links (vless-reality, tuic)');
    }
  }

  async function prepare(cfgPath) {
    if (!enabled) {
      await publishLinks();
      return;
    }
    try {
      await fsp.mkdir(LOG_DIR, { recursive: true });
      await probeTools();
      const c = await loadCreds();
      const cp = certPaths();
      const o = { tcpPort: 0, udpPort: 0, directPort: 0, ...c, sni, tuicSni, certPath: cp.cert, keyPath: cp.key };
      const firstStart = !state.singbox || state.singbox.exited;
      const notes = [];
      // Per-inbound degrade: one failing inbound must never take the other down.
      if (tcpPort) {
        if ([PORT, ZEN_PORT, EGRESS_PORT].includes(tcpPort)) {
          notes.push(`RELAY_TCP_PORT ${tcpPort} conflicts with a reserved port`);
        } else if (firstStart && !(await canBindTcp(tcpPort))) {
          notes.push(`tcp port ${tcpPort} is busy`);
        } else {
          o.tcpPort = tcpPort;
        }
      }
      if (udpPort) {
        if ([PORT, ZEN_PORT, EGRESS_PORT].includes(udpPort)) {
          notes.push(`RELAY_UDP_PORT ${udpPort} conflicts with a reserved port`);
        } else if (!(await ensureCert())) {
          notes.push('tuic cert generation failed; TUIC disabled');
        } else if (firstStart && !(await canBindUdp(udpPort))) {
          notes.push(`udp port ${udpPort} is busy`);
        } else {
          o.udpPort = udpPort;
        }
      }
      if (directPort) {
        if ([PORT, ZEN_PORT, EGRESS_PORT, tcpPort, udpPort].includes(directPort)) {
          notes.push(`RELAY_DIRECT_PORT ${directPort} conflicts with another port`);
        } else if (firstStart && !(await canBindTcp(directPort))) {
          notes.push(`direct port ${directPort} is busy`);
        } else {
          o.directPort = directPort;
        }
      }
      if (!o.tcpPort && !o.udpPort && !o.directPort) throw new Error(notes.join('; ') || 'no usable relay port');
      const before = await fsp.readFile(cfgPath, 'utf8');
      const cfg = JSON.parse(before);
      relayInject(cfg, o);
      await fsp.writeFile(cfgPath, JSON.stringify(cfg, null, 2));
      const code = await runCommand(SINGBOX_PATH, ['check', '-c', cfgPath], {
        logFile: path.join(LOG_DIR, 'relay-check.log'),
        timeoutMs: 20000,
      });
      if (code !== 0) {
        await fsp.writeFile(cfgPath, before);
        throw new Error(`sing-box check failed (${code})`);
      }
      state.relay.error = notes.join('; ');
      log(`relay ready vpngate=${o.tcpPort || 0} direct=${o.directPort || 0} tuic=${o.udpPort || 0}${state.relay.error ? ` note=${state.relay.error}` : ''}`);
      await persistLinks();
    } catch (e) {
      state.relay.error = e.message;
      log('relay disabled:', e.message);
      try {
        const cfg = JSON.parse(await fsp.readFile(cfgPath, 'utf8'));
        cfg.inbounds = (cfg.inbounds || []).filter((i) => i.tag !== 'relay-vless' && i.tag !== 'relay-tuic');
        await fsp.writeFile(cfgPath, JSON.stringify(cfg, null, 2));
      } catch {}
    }
  }

  // Client links used to exist only in the /relay response. They are published
  // through the shared link store so they land in <LINKS_DIR>/relay.txt and in
  // all.txt alongside every other provider's links.
  async function persistLinks() {
    try {
      const v = view();
      const lines = [];
      if (!v.host) {
        lines.push('# host unknown: set PUBLIC_URL (or RELAY_HOST) so the links are usable');
      }
      if (v.tcp && v.tcp.link) {
        lines.push(`[vless-reality] ${v.tcp.link}`);
      } else {
        lines.push('[vless-reality] disabled');
      }
      if (v.direct && v.direct.link) {
        lines.push(`[vless-direct] ${v.direct.link}`);
      } else {
        lines.push('[vless-direct] disabled');
      }
      if (v.udp && v.udp.link) {
        lines.push(`[tuic] ${v.udp.link}`);
        if (v.udp.certSha256) lines.push(`[tuic-cert-sha256] ${v.udp.certSha256}`);
      } else {
        lines.push('[tuic] disabled');
      }
      if (v.error) lines.push(`[note] ${v.error}`);
      await linksPut('relay', lines, 'relay client links (vless-reality, tuic)');
    } catch (e) {
      log('relay links persist failed:', e.message);
    }
  }

  async function writeDirectConfig(cfgPath) {
    const cfg = {
      log: { level: 'info' },
      outbounds: [{ type: 'direct', tag: 'direct' }],
      inbounds: [{ type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: EGRESS_PORT }],
      route: { final: 'direct' },
    };
    await fsp.writeFile(cfgPath, JSON.stringify(cfg, null, 2));
  }

  function certSha256() {
    try {
      const pem = fs.readFileSync(certPaths().cert, 'utf8');
      const m = pem.match(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/);
      if (!m) return '';
      return crypto.createHash('sha256').update(Buffer.from(m[1].replace(/\s+/g, ''), 'base64')).digest('hex');
    } catch {
      return '';
    }
  }

  function realityLink(c, host, port, tag) {
    return `vless://${c.uuid}@${host}:${port}?encryption=none&security=reality&sni=${encodeURIComponent(sni)}&fp=chrome&pbk=${encodeURIComponent(c.publicKey || '')}&sid=${c.shortId || ''}&type=tcp&headerType=none#${encodeURIComponent(tag)}`;
  }

  function view() {
    const host = publicHost();
    const tcpPub = relayInt(env.RELAY_TCP_PUBLIC_PORT) || tcpPort;
    const udpPub = relayInt(env.RELAY_UDP_PUBLIC_PORT) || udpPort;
    const dirPub = relayInt(env.RELAY_DIRECT_PUBLIC_PORT) || directPort;
    const c = creds || {};
    // Two VLESS nodes sharing one credential pair; only the port and the egress
    // differ, so a client switches by pasting the other link.
    const vless = tcpPort && c.uuid ? realityLink(c, host, tcpPub, 'vpngate-relay') : '';
    const vlessDirect = directPort && c.uuid ? realityLink(c, host, dirPub, 'vpngate-relay-direct') : '';
    const tuic = udpPort && c.uuid
      ? `tuic://${c.uuid}:${encodeURIComponent(c.tuicPassword || '')}@${host}:${udpPub}?congestion_control=bbr&alpn=h3&sni=${encodeURIComponent(tuicSni)}&allow_insecure=1#${encodeURIComponent('vpngate-relay-tuic')}`
      : '';
    return {
      enabled,
      host,
      tcp: tcpPort ? { port: tcpPort, publicPort: tcpPub, egress: 'vpngate', uuid: c.uuid, publicKey: c.publicKey, shortId: c.shortId, sni, link: vless } : null,
      direct: directPort ? { port: directPort, publicPort: dirPub, egress: 'host', uuid: c.uuid, publicKey: c.publicKey, shortId: c.shortId, sni, link: vlessDirect } : null,
      udp: udpPort ? { port: udpPort, publicPort: udpPub, uuid: c.uuid, password: c.tuicPassword, sni: tuicSni, certSha256: certSha256(), link: tuic } : null,
      error: state.relay.error || '',
      createdAt: c.createdAt || '',
    };
  }

  async function api(req, res, p) {
    if (req.method === 'GET' && p === '/relay') {
      if (!creds) {
        try { await loadCreds(); } catch {}
      }
      return json(res, 200, { ...view(), linksFile: linksFileFor('relay'), linksDir: LINKS_DIR });
    }
    if (req.method === 'POST' && p === '/relay/rotate') {
      try { await fsp.unlink(credFile); } catch {}
      creds = null;
      await startSingbox();
      await persistLinks();
      return json(res, 200, view());
    }
    return json(res, 404, { error: 'not found' });
  }

  return {
    enabled,
    prepare,
    publishLinks,
    setPublicUrl,
    api,
    view,
    probeTools,
    writeDirectConfig,
    summary: () => ({ enabled, tcpPort, udpPort, error: state.relay.error || '', egressFallback: state.relay.egressFallback || false, tools: state.tools || null }),
  };
}

if (typeof module !== 'undefined') module.exports = { createRelay, relayInject, relayBuildInbounds, genSelfSignedCert };

if (typeof process !== 'undefined' && Array.isArray(process.argv)
    && process.argv.includes('--relay-selftest')
    && /relay-core\.js$/.test(String(process.argv[1] || ''))) {
  const fs2 = require('fs');
  const path2 = require('path');
  const os = require('os');
  const crypto2 = require('crypto');
  const dir = fs2.mkdtempSync(path2.join(os.tmpdir(), 'relay-selftest-'));
  const cert = path2.join(dir, 'cert.pem');
  const key = path2.join(dir, 'key.pem');
  const sc = genSelfSignedCert('www.microsoft.com');
  fs2.writeFileSync(cert, sc.certPem);
  fs2.writeFileSync(key, sc.keyPem);
  const kp = crypto2.generateKeyPairSync('x25519');
  const cfg = {
    log: { level: 'info' },
    outbounds: [{ type: 'direct', tag: 'direct' }],
    inbounds: [{ type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 18080 }],
    route: { final: 'direct' },
  };
  relayInject(cfg, {
    tcpPort: 23456,
    udpPort: 23457,
    sni: 'www.microsoft.com',
    tuicSni: 'www.microsoft.com',
    uuid: '11111111-1111-4111-8111-111111111111',
    tuicPassword: 'selftest-password',
    shortId: '0123456789abcdef',
    privateKey: kp.privateKey.export({ format: 'jwk' }).d,
    publicKey: kp.publicKey.export({ format: 'jwk' }).x,
    certPath: cert,
    keyPath: key,
  });
  const out = process.argv[process.argv.indexOf('--relay-selftest') + 1] || path2.join(dir, 'sb.json');
  fs2.writeFileSync(out, JSON.stringify(cfg, null, 2));
  console.log(out);
  process.exit(0);
}

'use strict';

// Crash-safety net: an escaped rejection must not take the whole node down
// (panel restarts cost minutes). Log and keep serving.
process.on('unhandledRejection', (err) => {
  log('unhandledRejection (kept alive):', err && err.message ? err.message : String(err));
});
process.on('uncaughtException', (err) => {
  log('uncaughtException (kept alive):', err && err.message ? err.message : String(err));
});

const relay = createRelay({
  fs, fsp, path, crypto, net,
  dgram: require('dgram'),
  env, LOG_DIR, log, runCommand, state,
  SINGBOX_PATH, EGRESS_PORT, PORT, ZEN_PORT, PUBLIC_URL,
  startSingbox: (...a) => startSingbox(...a),
  TEMPLATE, VERSION, linksPut, linksFileFor, LINKS_DIR,
  getPublicUrl: () => PUBLIC_URL,
});

// Deployment preflight: report python3/curl/openssl to /status even before the
// relay ports are enabled, so a host missing a tool is visible up front.
relay.probeTools().catch(() => {});

if (relay.enabled) {
  const _relayStartSingbox = startSingbox;
  startSingbox = async function () {
    await relay.prepare(path.join(LOG_DIR, 'sb.json'));
    return _relayStartSingbox();
  };

  // Leak-free degrade: if the VPNGate egress fails to bootstrap, do NOT bring
  // the relay inbounds up on the host's real IP. Annotate and rethrow so core
  // can do its normal direct-fallback for the gateway only.
  const _relayBootstrapEgress = bootstrapEgress;
  bootstrapEgress = async function () {
    try {
      await ensureCurlBin(); // hosts without curl get a static one before preflight
      return await _relayBootstrapEgress();
    } catch (e) {
      state.relay.error = `vpngate bootstrap failed: ${e.message}`;
      state.relay.egressFallback = true;
      log('relay stays down:', state.relay.error);
      throw e;
    }
  };

  const _relayHandleControl = handleControl;
  handleControl = async function (req, res, u) {
    const p = u.pathname.slice('/_zen/node/v1'.length) || '/';
    if (p === '/relay' || p.startsWith('/relay/')) {
      if (!authOk(req)) return json(res, 401, { error: 'unauthorized' });
      if (state.updating && req.method === 'POST') return json(res, 409, { error: 'update in progress' });
      try {
        return await relay.api(req, res, p);
      } catch (e) {
        return json(res, 500, { error: e.message });
      }
    }
    return _relayHandleControl(req, res, u);
  };

  // The host may only become known when a real request arrives (no PUBLIC_URL,
  // no RELAY_HOST). Republish then, so links never keep a loopback host.
  onPublicUrlLearned = (function (prev) {
    return function (url) {
      relay.setPublicUrl();
      if (typeof prev === 'function') {
        try { prev(url); } catch (e) { log('public url hook failed:', e.message); }
      }
    };
  })(onPublicUrlLearned);

  // Publish links at boot, not only once startAll reaches startSingbox: on a
  // host whose egress fails, startAll aborts before sing-box ever runs and the
  // operator would find no relay.txt at all.
  setTimeout(() => {
    relay.publishLinks()
      .then(() => log('relay links pre-published'))
      .catch((e) => log('relay pre-publish skipped:', e.message));
  }, 800).unref?.();

  const _relayStatus = status;
  status = async function () {
    const s = await _relayStatus();
    s.relay = relay.summary();
    return s;
  };

  const _relayManifest = manifest;
  manifest = function () {
    const m = _relayManifest();
    if (!m.capabilities.includes('relay')) m.capabilities.push('relay');
    return m;
  };

  if (String(env.RELAY_TEST_EGRESS || '') === 'direct') {
    bootstrapEgress = async function () {
      await relay.writeDirectConfig(path.join(LOG_DIR, 'sb.json'));
      await startSingbox();
      if (!(await waitTcp(EGRESS_PORT, 30000))) throw new Error('sing-box did not listen');
      if (!(await verifyEgress(60000))) throw new Error('egress check failed');
    };
  }
} else {
  const _relayStatusOff = status;
  status = async function () {
    const s = await _relayStatusOff();
    s.relay = relay.summary();
    return s;
  };
}

