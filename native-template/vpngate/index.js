#!/usr/bin/env node
'use strict';

/*
 * zen-node single-file deployment (generated)
 *
 * Template: vpngate
 * Version:  2026.12.10.3-o2a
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
 *   POST /_zen/node/v1/reload      re-check the release and swap changed binaries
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

const TEMPLATE = 'vpngate';
const VERSION = '2026.12.10.3-o2a';
const DEFAULT_NODE_ID = 'vpngate-1';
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
const BOOT_PROBE_ROTATE_MIN = Math.max(1, Number(env.BOOT_PROBE_ROTATE_MIN || 1));
const BOOT_PROBE_MAX_ROTATE = Math.max(0, Number(env.BOOT_PROBE_MAX_ROTATE == null ? 4 : env.BOOT_PROBE_MAX_ROTATE));
const BOOT_PROBE_RETRY_SEC = Math.max(0, Number(env.BOOT_PROBE_RETRY_SEC == null ? 2 : env.BOOT_PROBE_RETRY_SEC));
// Periodic real-completion probe. 3600 = hourly; 0 disables it.
const PROBE_CHAT_INTERVAL_SEC = Math.max(0, Number(env.PROBE_CHAT_INTERVAL_SEC == null ? 900 : env.PROBE_CHAT_INTERVAL_SEC));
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

// Templates that front a keyed local gateway (opencode2api) set this to
// `Bearer <local key>`; the data plane then forwards with that key injected.
let DATA_PLANE_AUTH = '';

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
let checksumsAt = 0;
// The list must expire. A node that runs for days would otherwise keep
// comparing against the release it saw at startup and never notice a new build,
// which is why an update needed a full process restart.
const CHECKSUM_TTL_MS = 5 * 60 * 1000;
async function loadChecksums(force = false) {
  if (!force && checksums && (Date.now() - checksumsAt) < CHECKSUM_TTL_MS) return checksums;
  try {
    const text = await fetchText(`${ASSETS_BASE_URL}/sha256sums.txt`, 30000);
    const map = {};
    for (const line of text.split(/\r?\n/)) {
      const m = line.trim().match(/^([0-9a-f]{64})\s+\*?(.+)$/i);
      if (m) map[m[2]] = m[1].toLowerCase();
    }
    checksums = map;
    checksumsAt = Date.now();
    log(`checksums loaded (${Object.keys(map).length})`);
  } catch (e) {
    log('checksums unavailable:', e.message);
    checksums = {};
    // Retry later rather than caching the failure forever.
    checksumsAt = Date.now();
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

// Hashing a 92 MB sing-box on every /status would be wasteful; the file only
// changes when mtime or size changes.
const shaCache = new Map();
async function sha256FileCached(file) {
  const st = fs.statSync(file);
  const hit = shaCache.get(file);
  if (hit && hit.mtimeMs === st.mtimeMs && hit.size === st.size) return hit.sha;
  const sha = await sha256File(file);
  shaCache.set(file, { mtimeMs: st.mtimeMs, size: st.size, sha });
  return sha;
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
  // A binary restored from .bak must not be re-fetched: the release still says
  // the new build, and comparing again would pull the bad file straight back
  // and undo the rollback.
  if (rollbackKeep.has(name) && fs.existsSync(dest)) {
    if (executable) {
      try { fs.chmodSync(dest, 0o755); } catch {}
    }
    return dest;
  }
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
    // Keep the build that is currently working. If the replacement fails to
    // start, startAll() can put this back instead of leaving the node broken
    // until the container is rebuilt.
    try {
      fs.copyFileSync(dest, `${dest}.bak`);
    } catch (e) {
      log(`backup ${name} failed:`, e.message);
    }
    log(`asset ${name} checksum mismatch, redownloading`);
  }
  fs.mkdirSync(dir, { recursive: true });
  log(`downloading ${url}`);
  const { bytes, sha } = await downloadToFile(url, dest, want, executable);
  log(`asset ${name} ready (${bytes} bytes sha=${sha.slice(0, 12)})`);
  return dest;
}

// Names restored from .bak in this process; ensureAsset() honours them.
const rollbackKeep = new Set();

function restoreAssetBackup(name) {
  // Assets live in ASSET_DIR, the vpngate scripts in SCRIPT_DIR.
  for (const dir of [ASSET_DIR, SCRIPT_DIR]) {
    const dest = path.join(dir, name);
    const bak = `${dest}.bak`;
    try {
      if (!fs.existsSync(bak)) continue;
      fs.rmSync(dest, { force: true });
      fs.renameSync(bak, dest);
      fs.chmodSync(dest, 0o755);
      rollbackKeep.add(name);
      log(`restored ${name} from .bak after a failed start`);
      return true;
    } catch (e) {
      log(`restore ${name} failed:`, e.message);
      return false;
    }
  }
  return false;
}

async function binariesState() {
  const out = {};
  for (const name of ['zen-direct', 'sing-box', 'wireproxy', 'wgcf', 'opencode2api']) {
    const p = path.join(ASSET_DIR, name);
    try {
      if (!fs.existsSync(p)) continue;
      const st = fs.statSync(p);
      out[name] = {
        exists: true,
        size: st.size,
        mtime: st.mtime.toISOString(),
        sha256: await sha256FileCached(p),
        backup: fs.existsSync(`${p}.bak`),
      };
    } catch (e) {
      out[name] = { exists: false, error: e.message };
    }
  }
  return out;
}

function findZenDirect() {
  const candidates = [env.ZEN_DIRECT_PATH, path.resolve('zen-direct'), path.resolve('bin/zen-direct')].filter(Boolean);
  for (const c of candidates) {
    try { if (fs.existsSync(c) && fs.statSync(c).isFile()) return path.resolve(c); } catch {}
  }
  return '';
}

// A manual reload makes the release the source of truth for the rest of the
// process. Without this a stale `zen-direct` shipped next to index.js keeps
// winning the lookup and the reload reports success while the old binary runs.
let zenDirectReleasePinned = false;
async function ensureZenDirect(refresh = false) {
  if (refresh) zenDirectReleasePinned = true;
  if (!zenDirectReleasePinned) {
    const local = findZenDirect();
    if (local) {
      try { fs.chmodSync(local, 0o755); } catch {}
      return local;
    }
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
        authorization: DATA_PLANE_AUTH || 'Bearer public',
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

// A 200 alone proves nothing: the gateway can answer with an error envelope or
// an empty stream. Only a choices array is evidence of a real completion.
function probeBodyLooksLikeCompletion(text) {
  return /"choices"\s*:/.test(String(text || ''));
}

function probeBodySnippet(text) {
  return String(text || '').slice(0, 160);
}

function recordProbe(context, status, ok, extra) {
  const e = extra || {};
  state.lastProbeAt = Date.now();
  state.lastProbe = {
    at: new Date(state.lastProbeAt).toISOString(),
    context,
    status: Number(status) || 0,
    ok: !!ok,
    fake: !ok && Number(status) === 200,
    attempt: Number(e.attempt) || 0,
    latencyMs: Number(e.latencyMs) || 0,
    body: probeBodySnippet(e.body),
  };
}

let probeInFlight = false;
// Same recovery ladder as the boot probe, for rotate and periodic checks.
// Runs at most one probe at a time and never calls rotate(), so the caller can
// hold state.rotateInFlight while it runs.
async function probeChatWithRecovery(context) {
  if (probeInFlight) {
    log(`probe (${context}) skipped: another probe is in flight`);
    return false;
  }
  probeInFlight = true;
  // BOOT_PROBE_TRIES=0 disables the boot probe only; an explicit rotate/hourly
  // probe still gets one attempt instead of recording a false failure.
  // The hourly probe is a health sample, not a repair job: resetting sessions
  // and rotating egress every hour is worse than reporting the 429 as-is.
  const periodic = context === 'periodic';
  const tries = periodic ? 1 : Math.max(1, BOOT_PROBE_TRIES);
  try {
    let rotations = 0;
    let attempt = 0;
    let lastStatus = 0;
    let lastLatencyMs = 0;
    let lastBody = '';
    for (attempt = 1; attempt <= tries; attempt++) {
      const startedAt = Date.now();
      let r = null;
      let err = null;
      try {
        r = await probeChat();
      } catch (e) {
        err = e;
      }
      lastLatencyMs = Date.now() - startedAt;
      lastStatus = r ? r.status : 0;
      lastBody = r ? String(r.body || '') : String((err && err.message) || 'probe error');
      if (lastStatus === 200 && probeBodyLooksLikeCompletion(lastBody)) {
        recordProbe(context, 200, true, { attempt, latencyMs: lastLatencyMs });
        log(`probe (${context}) #${attempt}/${tries} -> 200 real completion ${lastLatencyMs}ms`);
        return true;
      }
      if (lastStatus === 200) {
        log(`probe (${context}) #${attempt}/${tries} -> fake 200 without choices: ${probeBodySnippet(lastBody)}`);
      } else {
        log(`probe (${context}) #${attempt}/${tries} -> ${lastStatus} ${probeBodySnippet(lastBody)}`);
      }
      if (periodic || attempt >= tries) break;
      // A direct-fallback node has no egress to rotate; restarting the gateway
      // with proxy=true here would point it at a dead port.
      if (lastStatus === 429 && EGRESS_MODE === 'auto' && state.egress.state === 'running'
        && !state.egressFallbackToDirect && rotations < BOOT_PROBE_MAX_ROTATE) {
        rotations++;
        log(`probe rotating egress for 429 (${rotations}/${BOOT_PROBE_MAX_ROTATE})`);
        try {
          await rotateEgress('probe');
        } catch (e) {
          log('probe rotate failed:', (e && e.message) || String(e));
          if (BOOT_PROBE_RETRY_SEC > 0) await sleep(BOOT_PROBE_RETRY_SEC * 1000);
          continue;
        }
        if (state.gateway) await state.gateway.stop();
        startGateway(true);
        const health = await waitGatewayHealth(120000);
        if (!health) {
          log('probe rotate: gateway health timeout');
          break;
        }
        state.gatewayHealth = health;
        state.runId = health.run_id || state.runId;
        state.egressIp = health.egress_ip || state.egress.ip || '';
        state.up429 = Number((health.stats && health.stats.up429) || 0);
        state.up429Base = state.up429;
        state.lastRotateAt = Date.now();
        continue;
      }
      if (BOOT_PROBE_RETRY_SEC > 0) await sleep(BOOT_PROBE_RETRY_SEC * 1000);
    }
    recordProbe(context, lastStatus, false, { attempt, latencyMs: lastLatencyMs, body: lastBody });
    log(`probe (${context}) failed after ${attempt} attempt(s): status=${lastStatus} ${probeBodySnippet(lastBody)}`);
    return false;
  } finally {
    probeInFlight = false;
  }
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
      // The CONNECT socket can be reset while the caller is still wiring up the
      // TLS request; an unhandled 'error' here kills the whole node. The request
      // timeout still fails the check.
      socket.on('error', () => {
        try { socket.destroy(); } catch {}
      });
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
      let req;
      // Keep the tunnel socket's error path attached for its whole life: a RST
      // after the response ended must not become an unhandled 'error'.
      socket.on('error', (e) => {
        if (req) {
          try { req.destroy(e); } catch {}
        }
      });
      req = https.request({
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
  gatewayRunId: '',
  gatewayVersion: '',
  egressIp: '',
  up429: 0,
  up429Base: 0,
  lastRotateAt: 0,
  lastProbe: null,
  lastProbeAt: 0,
  rotateInFlight: false,
  lastBootstrapAt: 0,
  lastEgressCheck: 0,
  updating: false,
  restarting: false,
};

let bootstrapInFlight = false;
let binaryRollbackInFlight = false;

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

function startGateway(useProxy) {
  try { fs.chmodSync(ZEN_DIRECT_PATH, 0o755); } catch {}
  const gatewayRunId = crypto.randomUUID();
  const gatewayEnv = {
    ...process.env,
    PORT: String(ZEN_PORT),
    LOG_FILE: path.join(LOG_DIR, 'gateway.log'),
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

// Snapshot both directories instead of only zen-direct/sing-box: the templates
// also fetch wireproxy, wgcf and the vpngate scripts, and those need the same
// rollback and reporting as the core binaries.
function dirSnapshot(dir) {
  const out = new Map();
  try {
    for (const f of fs.readdirSync(dir)) {
      if (f.endsWith('.bak') || f.includes('.part-')) continue;
      try {
        const st = fs.statSync(path.join(dir, f));
        out.set(f, `${st.mtimeMs}:${st.size}`);
      } catch {}
    }
  } catch {}
  return out;
}

function snapshotAssets() {
  const m = dirSnapshot(ASSET_DIR);
  for (const [k, v] of dirSnapshot(SCRIPT_DIR)) {
    if (!m.has(k)) m.set(k, v);
  }
  return m;
}

function diffAssets(before, after) {
  const changed = [];
  for (const [name, sig] of after) {
    if (before.get(name) !== sig) changed.push(name);
  }
  return changed;
}

async function prepareAssets(refresh = false) {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  fs.mkdirSync(ASSET_DIR, { recursive: true });
  // Dropping the list is how a forced check works; loadChecksums() refetches it.
  if (refresh) {
    checksums = null;
    // A forced reload is only meaningful if the release list could actually be
    // read. Without it ensureAsset() has no expected hash, keeps the existing
    // file and the reload would restart the old binary while reporting ok.
    const sums = await loadChecksums(true);
    if (!sums['zen-direct']) {
      throw new Error('release checksums unavailable; cannot verify zen-direct');
    }
  }

  const before = snapshotAssets();
  ZEN_DIRECT_PATH = await ensureZenDirect(refresh);
  if (EGRESS_MODE === 'auto') {
    SINGBOX_PATH = await ensureAsset('sing-box', `${ASSETS_BASE_URL}/sing-box`, true);
    await ensureTemplateAssets();
  }
  return { changed: diffAssets(before, snapshotAssets()) };
}

async function startAll(carriedAssetChanges = []) {
  if (bootstrapInFlight) return;
  bootstrapInFlight = true;
  let assetChanges = Array.isArray(carriedAssetChanges) ? carriedAssetChanges : [];
  let stage = 'prepare';
  state.lastBootstrapAt = Date.now();
  state.phase = 'starting';
  state.lastError = '';
  try {
    // Fetch and verify before touching the running gateway. A failed download
    // must not take a working node down, and replacing a binary under a running
    // process is safe because the process keeps its own inode.
    const prepared = await prepareAssets();
    assetChanges = prepared.changed.length ? prepared.changed : carriedAssetChanges;
    state.lastBinaryCheck = new Date().toISOString();
    if (assetChanges.length) {
      state.lastBinaryUpdate = { at: new Date().toISOString(), changed: assetChanges };
      log(`binaries updated: ${assetChanges.join(',')}`);
    }
    stage = 'stop';
    if (state.gateway) {
      await state.gateway.stop();
      state.gateway = null;
    }
    let useProxy = false;
    stage = 'egress';
    if (EGRESS_MODE === 'auto') {
      try {
        await bootstrapEgress();
        state.egressFallbackToDirect = false;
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
    stage = 'start';
    startGateway(useProxy);
    stage = 'health';
    const health = await waitGatewayHealth(120000);
    if (!health) throw new Error('gateway health timeout');
    state.gatewayHealth = health;
    state.runId = health.run_id || '';
    state.egressIp = health.egress_ip || state.egress.ip || '';
    state.up429 = Number((health.stats && health.stats.up429) || 0);
    state.up429Base = state.up429;
    state.lastRotateAt = Date.now();
    stage = 'probe';
    if (useProxy && BOOT_PROBE_TRIES > 0) {
      let bootOk = false;
      let bootFails = 0;
      let bootRotations = 0;
      let bootAttempt = 0;
      let lastStatus = 0;
      let lastLatencyMs = 0;
      let lastBody = '';
      let lastFake = false;
      for (let attempt = 1; attempt <= BOOT_PROBE_TRIES; attempt++) {
        bootAttempt = attempt;
        const startedAt = Date.now();
        let r = null;
        let err = null;
        try {
          r = await probeChat();
        } catch (e) {
          err = e;
          log(`boot probe #${attempt}/${BOOT_PROBE_TRIES} error: ${e.message}`);
        }
        lastLatencyMs = Date.now() - startedAt;
        lastStatus = r ? r.status : 0;
        lastBody = r ? String(r.body || '') : String((err && err.message) || 'probe error');
        lastFake = lastStatus === 200 && !probeBodyLooksLikeCompletion(lastBody);
        if (lastStatus === 200 && probeBodyLooksLikeCompletion(lastBody)) {
          bootOk = true;
          recordProbe('boot', 200, true, { attempt, latencyMs: lastLatencyMs });
          log(`boot probe #${attempt}/${BOOT_PROBE_TRIES} -> 200 real completion ${lastLatencyMs}ms`);
          break;
        }
        bootFails++;
        if (lastStatus === 200) {
          log(`boot probe #${attempt}/${BOOT_PROBE_TRIES} -> fake 200 without choices: ${probeBodySnippet(lastBody)}`);
        } else {
          log(`boot probe #${attempt}/${BOOT_PROBE_TRIES} -> ${lastStatus} ${probeBodySnippet(lastBody)}`);
        }
        if (attempt >= BOOT_PROBE_TRIES) break;
        const canRotate = lastStatus === 429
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
      if (!bootOk) {
        recordProbe('boot', lastStatus, false, { attempt: bootAttempt, latencyMs: lastLatencyMs, body: lastBody });
        // A failed boot probe is not proof the node is down: upstream 429 or an
        // error envelope is reported in /status.probe and surfaced to clients,
        // while the data plane stays reachable. Keep the node running so the
        // caller sees the real upstream status instead of a dead node.
        log(`boot probe: no completion (status=${lastStatus}); starting anyway (probe.ok=false)`);
      }
    }
    state.phase = 'running';
    log(`running template=${TEMPLATE} node=${NODE_ID} egress=${useProxy ? state.egress.ip : 'direct'} run=${state.runId}`);
  } catch (e) {
    state.phase = 'error';
    state.lastError = e.message;
    log('start failed:', e.message);
    // Only roll back the component that actually failed. A quota or egress
    // problem is not evidence that a freshly installed zen-direct is bad, and
    // reverting it there would silently undo a good update.
    const CORE_ASSETS = new Set(['zen-direct']);
    const targets = assetChanges.filter((n) => {
      if (stage === 'egress') return !CORE_ASSETS.has(n);
      if (stage === 'start' || stage === 'health') return CORE_ASSETS.has(n);
      return false;
    });
    if (!binaryRollbackInFlight && targets.length) {
      const restored = targets.filter((n) => restoreAssetBackup(n));
      if (restored.length) {
        binaryRollbackInFlight = true;
        log(`rolled back to the previous binaries (${restored.join(',')}); retrying`);
        bootstrapInFlight = false;
        try {
          return await startAll();
        } finally {
          binaryRollbackInFlight = false;
        }
      }
    }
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

async function restartAll(carriedAssetChanges) {
  await stopAll();
  await startAll(carriedAssetChanges);
}

// Manual binary refresh. Drops the cached release list, restarts everything so
// prepareAssets() re-checks each file, and reports what changed in /status.
let maintenanceInFlight = false;
let reloadInFlight = false;
async function reloadBinaries() {
  if (reloadInFlight) return;
  if (state.rotateInFlight) {
    log('binary reload skipped: rotate in progress');
    return;
  }
  reloadInFlight = true;
  try {
    log('binary reload requested');
    binaryRollbackInFlight = false;
    // A manual reload is the way to retry a release that was rolled back.
    rollbackKeep.clear();
    // Fetch before stopping anything: a failed download must not take the node
    // down, and restartAll() stops the gateway before startAll() runs.
    const prepared = await prepareAssets(true);
    // Hand the change list to startAll(): the files are already swapped by the
    // time it runs its own prepare, so without this the rollback stage would
    // see nothing changed and leave an unhealthy new binary in place.
    await restartAll(prepared.changed);
    log(`binary reload finished: phase=${state.phase} changed=${prepared.changed.join(',') || 'none'}`);
  } catch (e) {
    state.lastError = `binary reload failed: ${e.message}`;
    log(`binary reload failed: ${e.message}`);
    throw e;
  } finally {
    reloadInFlight = false;
  }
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
  if (reloadInFlight) {
    log('rotate skipped: binary reload in progress');
    return;
  }
  if (bootstrapInFlight) {
    log('rotate skipped: bootstrap in progress');
    return;
  }
  state.rotateInFlight = true;
  try {
    log(`rotate start reason=${reason}`);
    if (EGRESS_MODE === 'auto') {
      await rotateEgress(reason);
      if (!(await verifyEgress(60000))) throw new Error('egress check after rotate failed');
      state.egressFallbackToDirect = false;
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
    if (!(await probeChatWithRecovery('rotate'))) {
      state.lastError = 'chat probe after rotate failed';
      log('rotate: chat probe after rotate failed (rotation itself kept)');
    }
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
    if (state.rotateInFlight || bootstrapInFlight || reloadInFlight) return;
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

    if (PROBE_CHAT_INTERVAL_SEC > 0 && state.phase === 'running'
      && !state.rotateInFlight && !bootstrapInFlight && !reloadInFlight
      && Date.now() - (state.lastProbeAt || state.startedAtGateway || state.startedAt) >= PROBE_CHAT_INTERVAL_SEC * 1000) {
      // Hold the same flag the control endpoints check, so a manual /rotate or
      // /stop answers 409 instead of racing the probe.
      state.rotateInFlight = true;
      try {
        if (state.phase === 'running') await probeChatWithRecovery('periodic');
      } finally {
        state.rotateInFlight = false;
      }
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
    capabilities: ['start', 'stop', 'restart', 'rotate', 'reload', 'logs', 'update', 'rollback'],
    update: { protocol: '1', maxBytes: UPDATE_MAX_BYTES, restartModes: ['exec', 'exit', 'crash'] },
    healthPath: '/health',
    dataPath: '/v1',
    probe: state.lastProbe || null,
    probeChatIntervalSec: PROBE_CHAT_INTERVAL_SEC,
    egressProbeIntervalSec: PROBE_INTERVAL_SEC,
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
    update: state.lastBinaryUpdate || null,
    lastBinaryCheck: state.lastBinaryCheck || null,
    binaries: await binariesState(),
    probe: state.lastProbe || null,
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
    if (req.method === 'POST' && p === '/reload') {
      if (maintenanceInFlight || bootstrapInFlight || reloadInFlight || state.rotateInFlight) {
        return json(res, 409, { error: 'busy' });
      }
      reloadBinaries().catch((e) => log('reload error:', e.message));
      return json(res, 202, {
        ok: true,
        note: 'checking the release for newer binaries; see /status update and binaries',
      });
    }
    if (req.method === 'GET' && p === '/logs') {
      const tail = Math.min(1000, Math.max(1, Number(u.searchParams.get('tail') || 200)));
      return json(res, 200, { lines: ring.slice(-tail) });
    }
    if (req.method === 'POST' && p === '/start') {
      if (maintenanceInFlight || bootstrapInFlight || reloadInFlight || state.rotateInFlight
        || state.phase === 'running' || state.phase === 'starting') {
        return json(res, 409, { error: 'already running' });
      }
      maintenanceInFlight = true;
      startAll()
        .catch((e) => log('start error:', e.message))
        .finally(() => { maintenanceInFlight = false; });
      return json(res, 202, { ok: true });
    }
    if (req.method === 'POST' && p === '/stop') {
      // A stop that lands during a reload or rotate would answer 202 and then
      // be undone by the restart those operations perform.
      if (maintenanceInFlight || bootstrapInFlight || reloadInFlight || state.rotateInFlight) {
        return json(res, 409, { error: 'busy' });
      }
      maintenanceInFlight = true;
      stopAll()
        .catch((e) => log('stop error:', e.message))
        .finally(() => { maintenanceInFlight = false; });
      return json(res, 202, { ok: true });
    }
    if (req.method === 'POST' && p === '/restart') {
      // startAll() returns immediately while bootstrapInFlight is set, so a
      // restart during a boot would stop the gateway and never start it again.
      // maintenanceInFlight also covers the stopAll() window, before startAll()
      // has set bootstrapInFlight.
      if (maintenanceInFlight || bootstrapInFlight || state.rotateInFlight || reloadInFlight) {
        return json(res, 409, { error: 'busy' });
      }
      maintenanceInFlight = true;
      restartAll()
        .catch((e) => log('restart error:', e.message))
        .finally(() => { maintenanceInFlight = false; });
      return json(res, 202, { ok: true });
    }
    if (req.method === 'POST' && p === '/rotate') {
      if (maintenanceInFlight || bootstrapInFlight || state.rotateInFlight || reloadInFlight) {
        return json(res, 409, { error: 'busy' });
      }
      maintenanceInFlight = true;
      rotate('manual')
        .catch((e) => log('rotate error:', e.message))
        .finally(() => { maintenanceInFlight = false; });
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
  if (DATA_PLANE_AUTH) headers.authorization = DATA_PLANE_AUTH;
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

// /health is the gateway's own health surface. Templates that front a gateway
// with a different health document (opencode2api) override this.
async function handleHealth(req, res) {
  proxyToGateway(req, res, 5000);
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
    handleHealth(req, res);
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


// Blocks inserted here run before the socket is bound, which is the only point
// where a template can still re-exec with different V8 flags. Anything that
// calls server.listen() earlier makes that impossible: the parent and child
// then race for the port and the parent wins with the old heap.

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
      // Leaving this set blocks every later POST, including update and rollback,
      // so a failed restart would lock the control API until the process dies.
      state.updating = false;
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
      // A manual trigger must not answer 202 when the refresh it asks for will
      // be dropped by the guard inside refreshVpngatePool().
      if (vpngateRefreshing || state.rotateInFlight || bootstrapInFlight || state.updating) {
        return json(res, 409, { error: 'busy' });
      }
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

// ---- opencode2api gateway ----------------------------------------------
// The data plane is opencode2api v1.5.2 instead of zen-direct. It stays
// anonymous (no Zen/Go keys) and sends free traffic through the existing
// VPNGate sing-box mixed inbound; WARP is disabled. The VPNGate selector,
// rotateEgress and verifyEgress above are unchanged and still own the egress.

const OPENCODE2API_VERSION = '1.5.2';
const OPENCODE2API_TAR_URL = env.OPENCODE2API_TAR_URL
  || `https://github.com/jasonxu114514/opencode2api/releases/download/v${OPENCODE2API_VERSION}/opencode2api_v${OPENCODE2API_VERSION}_linux_amd64.tar.gz`;
const OPENCODE2API_TAR_SHA = 'f3d7bd6cc1a620814b1c466ff78fb4ed173cb4b9cddac5216e1cfbc5b96c1744';
const OPENCODE2API_RAW_URL = String(env.OPENCODE2API_RAW_URL || '');
const OPENCODE2API_SHA256 = String(env.OPENCODE2API_SHA256 || '148eaa44eee809e14c9e52c5aefbea586b0be2edbe44ab99b290f6bab889d09e').toLowerCase();
const OPENCODE2API_SIZE = 13918392;
const OPENCODE2API_PATH = path.join(ASSET_DIR, 'opencode2api');
const OPENCODE2API_CONFIG = path.join(LOG_DIR, 'opencode2api.json');
const OPENCODE2API_LOCAL_KEY = crypto.randomBytes(24).toString('base64url');
// zen-direct (and the VPNGate selector that verifies each exit) uses the v1
// /zen origin with the public anonymous credential. Point the keyless lane at
// the same origin so opencode2api rides the lane the selector actually proved
// works through each VPNGate node; /inference is the default but is often
// IP-blocked on shared VPN exits. Override with OPENCODE2API_ANON_UPSTREAM.
const OPENCODE2API_ANON_UPSTREAM = String(env.OPENCODE2API_ANON_UPSTREAM || 'https://opencode.ai/zen');
DATA_PLANE_AUTH = `Bearer ${OPENCODE2API_LOCAL_KEY}`;

async function ensureOpencode2api() {
  fs.mkdirSync(ASSET_DIR, { recursive: true });
  const verified = async (p) => {
    try {
      const st = fs.statSync(p);
      if (st.size !== OPENCODE2API_SIZE) return false;
      return (await sha256File(p)) === OPENCODE2API_SHA256;
    } catch {
      return false;
    }
  };
  if (await verified(OPENCODE2API_PATH)) {
    try { fs.chmodSync(OPENCODE2API_PATH, 0o755); } catch {}
    return OPENCODE2API_PATH;
  }
  const dlLog = path.join(LOG_DIR, 'opencode2api-download.log');
  if (OPENCODE2API_RAW_URL) {
    log(`downloading opencode2api ${OPENCODE2API_VERSION} raw (${OPENCODE2API_RAW_URL})`);
    await downloadToFile(OPENCODE2API_RAW_URL, OPENCODE2API_PATH, OPENCODE2API_SHA256, true);
  } else {
    const tarPath = path.join(ASSET_DIR, `opencode2api_v${OPENCODE2API_VERSION}.tar.gz`);
    log(`downloading opencode2api ${OPENCODE2API_VERSION} tarball`);
    await downloadToFile(OPENCODE2API_TAR_URL, tarPath, null, false);
    const got = await sha256File(tarPath);
    if (got !== OPENCODE2API_TAR_SHA) {
      throw new Error(`opencode2api tarball sha256 mismatch: got ${got} want ${OPENCODE2API_TAR_SHA}`);
    }
    const extract = path.join(ASSET_DIR, 'opencode2api-extract');
    await fsp.rm(extract, { recursive: true, force: true });
    await fsp.mkdir(extract, { recursive: true });
    const code = await runCommand('tar', ['-xzf', tarPath, '-C', extract], {
      logFile: dlLog,
      timeoutMs: 120000,
    });
    if (code !== 0) throw new Error(`opencode2api tarball extract failed (exit ${code})`);
    const rel = path.join(extract, `opencode2api_v${OPENCODE2API_VERSION}_linux_amd64`, 'opencode2api');
    if (!fs.existsSync(rel)) throw new Error('opencode2api binary missing from tarball');
    await fsp.copyFile(rel, OPENCODE2API_PATH);
    try { fs.chmodSync(OPENCODE2API_PATH, 0o755); } catch {}
  }
  if (!(await verified(OPENCODE2API_PATH))) {
    throw new Error('opencode2api binary failed sha256/size verification');
  }
  log(`opencode2api ${OPENCODE2API_VERSION} ready ${OPENCODE2API_SIZE}B sha=${OPENCODE2API_SHA256.slice(0, 12)}`);
  return OPENCODE2API_PATH;
}

function writeOpencode2apiConfig(useProxy) {
  const webPort = distinctPort(Number(env.OPENCODE2API_WEB_PORT || 0) || (ZEN_PORT + 1), [PORT, ZEN_PORT, EGRESS_PORT]);
  const cfg = {
    listen: `127.0.0.1:${ZEN_PORT}`,
    server_keys: [OPENCODE2API_LOCAL_KEY],
    zen_keys: [],
    go_keys: [],
    anonymous: true,
    keys_direct: false,
    warp: { enabled: false, proxy_fallback: false, pool_size: 2, stack: 'ipv6', source_ipv6: '' },
    proxies: useProxy ? [`http://127.0.0.1:${EGRESS_PORT}`] : ['direct'],
    proxyfile: '',
    upstream: {
      zen: 'https://opencode.ai/zen',
      go: 'https://opencode.ai/zen/go',
      anonymous: OPENCODE2API_ANON_UPSTREAM,
      prompt_environment: {},
    },
    retry: {
      max_attempts: 3,
      timeout_seconds: 300,
      stream_resume_enabled: false,
      stream_resume_max_attempts: 1,
      stream_resume_timeout: 60,
    },
    models: {
      refresh_seconds: 300,
      protocols: {},
      aliases: {},
      strip_free_suffix: false,
      free_only: true,
      active_probes: false,
    },
    performance: {
      max_idle_conns: 2048,
      max_idle_conns_per_host: 256,
      max_conns_per_host: 0,
      idle_conn_timeout_seconds: 120,
      connect_timeout_seconds: 5,
      failure_cooldown_seconds: 15,
      attempt_timeout_seconds: 0,
      first_event_timeout_seconds: 0,
      max_anonymous_exits: 8,
      free_tier_block_seconds: 60,
    },
    logging: {
      level: 'info',
      ring_size: 2000,
      file_path: path.join(LOG_DIR, 'opencode2api.log'),
      dump_request_bodies: false,
    },
    webui: {
      enabled: false,
      listen: `127.0.0.1:${webPort}`,
      username: 'admin',
      password: '',
      session_ttl_minutes: 60,
    },
    prefer: 'zen',
    reasoning: { effort: 'high', effort_by_model: {} },
    rotation: {
      sota: { alias: 'sota', order: ['deepseek-v4.1-flash', 'glm-5.3', 'grok-4.6', 'kimi-k3', 'qwen3.8-max'] },
      sweet: { alias: 'sweet', order: [] },
      first_output_seconds: 30,
    },
  };
  fs.writeFileSync(OPENCODE2API_CONFIG, JSON.stringify(cfg, null, 2));
  return cfg;
}

// The bootstrap still fetches zen-direct (the VPNGate selector uses it as its
// per-candidate probe gateway) and sing-box; add the opencode2api binary.
const _o2aPrepareAssets = prepareAssets;
prepareAssets = async function (refresh = false) {
  const r = await _o2aPrepareAssets(refresh);
  await ensureOpencode2api();
  return r;
};

function startGateway(useProxy) {
  writeOpencode2apiConfig(!!useProxy);
  try { fs.chmodSync(OPENCODE2API_PATH, 0o755); } catch {}
  const gatewayRunId = crypto.randomUUID();
  state.gatewayRunId = gatewayRunId;
  const gatewayEnv = { ...process.env, NO_PROXY: '127.0.0.1,localhost', no_proxy: '127.0.0.1,localhost' };
  for (const k of ['HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY', 'https_proxy', 'http_proxy', 'all_proxy']) {
    delete gatewayEnv[k];
  }
  state.gateway = new Child('opencode2api', OPENCODE2API_PATH, ['-config', OPENCODE2API_CONFIG], {
    logFile: path.join(LOG_DIR, 'opencode2api.stdio.log'),
    cwd: LOG_DIR,
    env: gatewayEnv,
  });
  state.gateway.start();
  state.startedAtGateway = Date.now();
  log(`opencode2api gateway start listen=127.0.0.1:${ZEN_PORT} proxy=${useProxy ? `http://127.0.0.1:${EGRESS_PORT}` : 'direct'} warp=off`);
}

// opencode2api has /healthz, not /health; normalize it into the shape the core
// bootstrap expects (run_id/egress_ip/stats) and record its version.
async function waitGatewayHealth(timeoutMs = 300000) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const r = await httpGetJson(ZEN_PORT, '/healthz', 3000);
      last = r;
      if (r.status === 200 && r.json) {
        state.gatewayVersion = String(r.json.version || state.gatewayVersion || '');
        return {
          run_id: state.gatewayRunId || state.runId || '',
          egress_ip: state.egress.ip || '',
          version: state.gatewayVersion,
          ready: r.json.ready !== false,
          raw: r.json,
          stats: { up429: 0 },
        };
      }
    } catch {}
    await sleep(1000);
  }
  if (last) log(`opencode2api /healthz not ready: http=${last.status} body=${String(last.body || '').slice(0, 160)}`);
  return null;
}

// /health is synthesized: VPNGate owns the exit, so egress_ip comes from
// verifyEgress(), and opencode2api supplies the gateway version and readiness.
async function handleHealth(req, res) {
  let gateway = null;
  try {
    const r = await httpGetJson(ZEN_PORT, '/healthz', 3000);
    if (r.status === 200 && r.json) gateway = r.json;
  } catch {}
  if (gateway && gateway.version) state.gatewayVersion = String(gateway.version);
  const running = state.phase === 'running';
  const keys = (gateway && gateway.keys) || {};
  json(res, running ? 200 : 503, {
    ok: running,
    status: state.phase,
    ready: running && !!(gateway && gateway.ready !== false),
    run_id: state.runId || state.gatewayRunId || '',
    egress_ip: state.egress.ip || null,
    egress_ip6: state.egress.ip6 || null,
    gateway: {
      name: 'opencode2api',
      version: state.gatewayVersion || '',
      ready: !!(gateway && gateway.ready),
      warp: false,
      anonymous: !!keys.anonymous,
      zen_keys: Number(keys.zen || 0),
      go_keys: Number(keys.go || 0),
      models: (gateway && gateway.models) || null,
    },
    probe: state.lastProbe || null,
    templateType: TEMPLATE,
    version: VERSION,
    uptime_sec: Math.round((Date.now() - state.startedAt) / 1000),
    stats: { up429: Number(state.up429 || 0) },
  });
}

const _o2aStatus = status;
status = async function () {
  const s = await _o2aStatus();
  let gateway = null;
  try {
    const r = await httpGetJson(ZEN_PORT, '/healthz', 3000);
    if (r.status === 200 && r.json) gateway = r.json;
  } catch {}
  s.opencode2api = gateway
    ? {
      version: gateway.version || '',
      ready: !!gateway.ready,
      anonymous: !!(gateway.keys && gateway.keys.anonymous),
      warp: gateway.warp || null,
      models: gateway.models || null,
      proxies: gateway.proxies || null,
    }
    : null;
  s.egress_ip = state.egress.ip || null;
  s.egress_ip6 = state.egress.ip6 || null;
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

