'use strict';
// Local reverse proxy: cloudflared -> this -> opencode2api.
// Clients keep calling /v1 without a key; this injects the local server key.
const http = require('node:http');
const fs = require('node:fs');

const configPath = process.env.O2A_CONFIG || 'config.json';
let key = '';
try {
  const cfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  key = Array.isArray(cfg.server_keys) && cfg.server_keys.length ? String(cfg.server_keys[0]) : '';
} catch (err) {
  console.error(`proxy: cannot read ${configPath}: ${err.message}`);
  process.exit(1);
}
if (!key) {
  console.error(`proxy: no server_keys[0] in ${configPath}`);
  process.exit(1);
}

const port = Number(process.env.PORT || 8081);
const zenPort = Number(process.env.ZEN_PORT || 8080);
const zenHost = process.env.ZEN_HOST || '127.0.0.1';

const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade',
]);

const server = http.createServer((req, res) => {
  let path = req.url || '/';
  if (path === '/health') path = '/healthz';

  const headers = {};
  for (const [name, value] of Object.entries(req.headers)) {
    if (!HOP_BY_HOP.has(name)) headers[name] = value;
  }
  headers.host = `${zenHost}:${zenPort}`;
  if (path === '/v1' || path.startsWith('/v1/') || path.startsWith('/v1?')) {
    headers.authorization = `Bearer ${key}`;
    delete headers['x-api-key'];
  }

  const upstream = http.request(
    { host: zenHost, port: zenPort, method: req.method, path, headers },
    (upRes) => {
      res.writeHead(upRes.statusCode || 502, upRes.headers);
      upRes.pipe(res);
    },
  );
  upstream.on('error', (err) => {
    console.error(`proxy: upstream error ${req.method} ${path}: ${err.message}`);
    if (!res.headersSent) {
      res.writeHead(502, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: { type: 'proxy_error', message: 'upstream unavailable' } }));
    } else {
      res.destroy();
    }
  });
  req.on('aborted', () => upstream.destroy());
  res.on('close', () => {
    if (!res.writableEnded) upstream.destroy();
  });
  req.pipe(upstream);
});

server.requestTimeout = 0;
server.headersTimeout = 0;
server.keepAliveTimeout = 65000;
server.listen(port, '127.0.0.1', () => {
  console.log(`proxy: http://127.0.0.1:${port} -> http://${zenHost}:${zenPort} (auth injected for /v1)`);
});
