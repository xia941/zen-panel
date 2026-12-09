'use strict';
// Render the opencode2api config for this GitHub Actions run.
// Env: O2A_CONFIG_OUT, O2A_KEY, O2A_LISTEN, O2A_LOG, O2A_PROXY or O2A_PROXIES (JSON array).
const fs = require('node:fs');

const out = process.env.O2A_CONFIG_OUT;
const key = process.env.O2A_KEY;
if (!out || !key) {
  console.error('render-config: O2A_CONFIG_OUT and O2A_KEY are required');
  process.exit(1);
}

let proxies;
if (process.env.O2A_PROXIES) {
  proxies = JSON.parse(process.env.O2A_PROXIES);
} else if (process.env.O2A_PROXY) {
  proxies = [process.env.O2A_PROXY];
} else {
  proxies = ['direct'];
}
if (!Array.isArray(proxies) || proxies.length === 0) {
  console.error('render-config: proxies must be a non-empty array');
  process.exit(1);
}

const config = {
  listen: process.env.O2A_LISTEN || '127.0.0.1:8080',
  server_keys: [key],
  zen_keys: [],
  go_keys: [],
  anonymous: true,
  keys_direct: false,
  warp: {
    enabled: false,
    proxy_fallback: false,
    pool_size: 2,
    stack: 'ipv6',
    source_ipv6: '',
  },
  proxies,
  proxyfile: '',
  upstream: {
    zen: 'https://opencode.ai/zen',
    go: 'https://opencode.ai/zen/go',
    anonymous: 'https://opencode.ai/zen',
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
    file_path: process.env.O2A_LOG || '',
    dump_request_bodies: false,
  },
  webui: {
    enabled: false,
    listen: '127.0.0.1:8082',
    username: 'admin',
    password: 'disabled-local-webui-not-used',
    session_ttl_minutes: 720,
  },
  prefer: 'zen',
  reasoning: { effort: 'high', effort_by_model: {} },
};

fs.writeFileSync(out, `${JSON.stringify(config, null, 2)}\n`);
console.log(`render-config: wrote ${out} proxies=${JSON.stringify(proxies)}`);
