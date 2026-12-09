#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="${GITHUB_WORKSPACE:-$PWD}"
RUN="$ROOT/run"
BIN="$ROOT/bin"
mkdir -p "$RUN" "$BIN"

O2A_LOG="$RUN/opencode2api.log"
GW_STDIO="$RUN/opencode2api.stdio.log"
PX_STDIO="$RUN/proxy.stdio.log"
CF_LOG="$RUN/cloudflared.log"
FLAG="$RUN/rotate.flag"

PORT="${PORT:-8081}"
ZEN_PORT="${ZEN_PORT:-8080}"
EGRESS_PORT="${EGRESS_PORT:-18080}"
LOCAL_KEY="${LOCAL_KEY:-sk-gh-o2a-vpngate-20261209}"
O2A_CONFIG="$RUN/opencode2api.json"
PROBE_MODEL="${PROBE_MODEL:-deepseek-v4.1-flash-free}"
PROBE_INTERVAL="${PROBE_INTERVAL_SEC:-300}"
MAX_RUN="${MAX_RUN_SEC:-10800}"
case "$MAX_RUN" in
  ''|*[!0-9]*) MAX_RUN=10800 ;;
esac
if [ "$MAX_RUN" = "10800" ]; then
  MAX_RUN=$(( 9000 + RANDOM % 2400 ))
fi
if [ "${#MAX_RUN}" -gt 5 ]; then
  MAX_RUN=11400
elif [ "$MAX_RUN" -gt 11400 ]; then
  MAX_RUN=11400
fi

PROBE_PAYLOAD="$(printf '{"model":"%s","messages":[{"role":"system","content":"You are opencode, a coding agent. Answer concisely."},{"role":"user","content":"用一句话说明你能做什么。"},{"role":"assistant","content":"我可以帮你读写代码、运行命令、排查问题。"},{"role":"user","content":"好，只回复：ok"}],"max_tokens":128,"stream":true}' "$PROBE_MODEL")"

if [ -f "/tmp/vpngate_ready" ]; then
  export HTTPS_PROXY="http://127.0.0.1:$EGRESS_PORT" HTTP_PROXY="http://127.0.0.1:$EGRESS_PORT" ALL_PROXY="http://127.0.0.1:$EGRESS_PORT"
  export NO_PROXY="127.0.0.1,localhost"
  export no_proxy="$NO_PROXY"
elif [ -n "${PROXY_URL:-}" ]; then
  export HTTPS_PROXY="$PROXY_URL" HTTP_PROXY="$PROXY_URL"
  export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
  export no_proxy="$NO_PROXY"
fi

GW_PID=""
PROXY_PID=""
CF_PID=""
PUBLIC_URL=""
ok_count=0
fail_count=0
limit_count=0
tunnel_fail=0
tunnel_selftest_fails=0
cf_selfcheck_restarts=0
cf_starts=0
TUNNEL_STARTED=0

say()  { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
note() { say "NOTE $*";  echo "::notice::$*"; }
warn() { say "WARN $*";  echo "::warning::$*"; }

try_vpngate_switch() {
  if [ -f "/tmp/verified_nodes.json" ]; then
    say "VPNGate: 检测到 429，尝试热切换到下一个已验证 200 节点..."
    python3 scripts/switch_vpngate_node.py || true
    sleep 2
    local new_ip
    new_ip="$(curl -s --max-time 6 -x "http://127.0.0.1:$EGRESS_PORT" https://api.ipify.org 2>/dev/null || echo '?')"
    say "VPNGate: 切换完毕"
    printf '%s\n' "$new_ip" > "$RUN/egress-ip.txt"
    return 0
  fi
  return 1
}

if [ -f "/tmp/vpngate_ready" ]; then
  curr_ip="$(curl -s --max-time 6 -x "http://127.0.0.1:$EGRESS_PORT" https://api.ipify.org 2>/dev/null || echo '?')"
else
  curr_ip="$(curl -s --max-time 6 https://api.ipify.org 2>/dev/null || echo '?')"
fi
printf '%s\n' "$curr_ip" > "$RUN/egress-ip.txt"
say "VPNGate 当前出口已记录"

stop_proc() {
  local pid="$1" name="$2" i
  if [ -z "$pid" ]; then return 0; fi
  if ! kill -0 "$pid" 2>/dev/null; then return 0; fi
  kill -TERM "$pid" 2>/dev/null || true
  for i in $(seq 1 15); do
    if ! kill -0 "$pid" 2>/dev/null; then
      say "$name 已退出（${i}s）"
      return 0
    fi
    sleep 1
  done
  warn "$name 15s 没退，SIGKILL"
  kill -KILL "$pid" 2>/dev/null || true
}

cleanup() {
  local rc=$?
  trap - EXIT
  stop_proc "$CF_PID" cloudflared
  stop_proc "$PROXY_PID" proxy
  stop_proc "$GW_PID" opencode2api
  wait 2>/dev/null || true
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

finish_stats() {
  printf '%dh%02dm%02ds\n' $((SECONDS / 3600)) $(((SECONDS % 3600) / 60)) $((SECONDS % 60)) > "$RUN/uptime.txt"
  printf 'ok=%d limit=%d fail=%d\n' "$ok_count" "$limit_count" "$fail_count" > "$RUN/probe-stats.txt"
  local reg reconn proto
  reg="$(grep -c 'Registered tunnel connection' "$CF_LOG" 2>/dev/null || true)"
  reconn="$(grep -cE 'Connection terminated|Lost connection|Retrying' "$CF_LOG" 2>/dev/null || true)"
  proto="$(grep -o 'protocol=[a-z0-9]*' "$CF_LOG" 2>/dev/null | tail -n1 | cut -d= -f2 || true)"
  printf 'protocol=%s cf_starts=%s reg=%s reconnect=%s selftest_fail=%s cf_selfcheck_restarts=%s cf_crash_restarts=%s gw_crash_restarts=%s\n' \
    "${proto:-?}" "$cf_starts" "${reg:-0}" "${reconn:-0}" "$tunnel_selftest_fails" "$cf_selfcheck_restarts" "${cf_restarts:-0}" "${gw_restarts:-0}" > "$RUN/tunnel-stats.txt"
  say "TUNNEL_STATS protocol=${proto:-?} cf_starts=$cf_starts reg=${reg:-0} reconnect=${reconn:-0} selftest_fail=$tunnel_selftest_fails cf_selfcheck_restarts=$cf_selfcheck_restarts cf_crash_restarts=${cf_restarts:-0} gw_crash_restarts=${gw_restarts:-0}"
}

rotate() {
  local reason="$1" fast="${2:-}" floor=180
  if [ "$fast" = "fast" ]; then floor=0; fi
  printf '%s\n' "$reason" > "$FLAG"
  note "交班：$reason"
  finish_stats
  if [ "$SECONDS" -lt "$floor" ]; then
    say "起步过快，等 $((floor - SECONDS))s 再交班"
    sleep $((floor - SECONDS))
  fi
  exit 0
}

render_config() {
  if [ -f "/tmp/vpngate_ready" ]; then
    O2A_CONFIG_OUT="$O2A_CONFIG" \
    O2A_KEY="$LOCAL_KEY" \
    O2A_LISTEN="127.0.0.1:$ZEN_PORT" \
    O2A_LOG="$O2A_LOG" \
    O2A_PROXIES="[\"http://127.0.0.1:$EGRESS_PORT\"]" \
    node "$ROOT/scripts/render-config.js"
  else
    O2A_CONFIG_OUT="$O2A_CONFIG" \
    O2A_KEY="$LOCAL_KEY" \
    O2A_LISTEN="127.0.0.1:$ZEN_PORT" \
    O2A_LOG="$O2A_LOG" \
    O2A_PROXY="${PROXY_URL:-}" \
    node "$ROOT/scripts/render-config.js"
  fi
}

start_gateway() {
  render_config
  "$BIN/opencode2api" -config "$O2A_CONFIG" >>"$GW_STDIO" 2>&1 &
  GW_PID=$!
  PORT="$PORT" ZEN_PORT="$ZEN_PORT" O2A_CONFIG="$O2A_CONFIG" \
    node "$ROOT/scripts/proxy.js" >>"$PX_STDIO" 2>&1 &
  PROXY_PID=$!
  say "opencode2api pid=$GW_PID port=$ZEN_PORT; proxy pid=$PROXY_PID port=$PORT (egress 127.0.0.1:$EGRESS_PORT)"
}

http_code() {
  local url="$1" t="${2:-5}" c
  c="$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' --max-time "$t" "$url" 2>/dev/null || true)"
  printf '%s' "${c:-000}"
}

wait_local_health() {
  local deadline=$((SECONDS + ${1:-120})) zen proxy
  while [ "$SECONDS" -lt "$deadline" ]; do
    zen="$(http_code "http://127.0.0.1:$ZEN_PORT/healthz" 5)"
    proxy="$(http_code "http://127.0.0.1:$PORT/healthz" 5)"
    if [ "$zen" = "200" ] && [ "$proxy" = "200" ]; then return 0; fi
    if ! kill -0 "$GW_PID" 2>/dev/null; then
      warn "opencode2api 进程已退出（zen=$zen）"
      return 1
    fi
    if [ -n "$PROXY_PID" ] && ! kill -0 "$PROXY_PID" 2>/dev/null; then
      warn "proxy 进程已退出（proxy=$proxy）"
      return 1
    fi
    sleep 2
  done
  warn "本地未就绪：opencode2api /healthz=$zen proxy /healthz=$proxy"
  return 1
}

start_tunnel() {
  if [ "$TUNNEL_STARTED" = "0" ]; then
    : > "$CF_LOG"
    TUNNEL_STARTED=1
  fi
  cf_starts=$((cf_starts + 1))
  if [ -n "${CF_TUNNEL_TOKEN:-}" ] && [ "${CF_TUNNEL_TOKEN}" != "quick" ] && [ "${CF_TUNNEL_TOKEN}" != "none" ]; then
    env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
      "$BIN/cloudflared" tunnel --no-autoupdate --loglevel info run --token "$CF_TUNNEL_TOKEN" >>"$CF_LOG" 2>&1 &
    CF_PID=$!
    if [ -n "${ZEN_PUBLIC_HOST:-}" ]; then PUBLIC_URL="https://$ZEN_PUBLIC_HOST"; fi
    say "named tunnel pid=$CF_PID"
    if [ -z "$PUBLIC_URL" ]; then
      local j
      for j in $(seq 1 10); do
        PUBLIC_URL="$(grep -oE '"hostname":"[^"]+"' "$CF_LOG" 2>/dev/null | head -n1 | sed -E 's/.*:"([^"]+)"/\1/' || true)"
        if [ -n "$PUBLIC_URL" ]; then PUBLIC_URL="https://$PUBLIC_URL"; break; fi
        if ! kill -0 "$CF_PID" 2>/dev/null; then break; fi
        sleep 2
      done
      if [ -n "$PUBLIC_URL" ]; then
        note "从隧道配置里读到域名"
      else
        warn "没设 ZEN_PUBLIC_HOST，也没从隧道配置里读到域名，公网自检将跳过"
      fi
    fi
  else
    warn "没有 CF_TUNNEL_TOKEN，用临时隧道（URL 每次都会变）"
    PUBLIC_URL=""
    : > "$RUN/public-url.txt"
    local attempt i
    for attempt in 1 2 3; do
      : > "$CF_LOG"
      env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
        "$BIN/cloudflared" tunnel --no-autoupdate --loglevel info --url "http://127.0.0.1:$PORT" >>"$CF_LOG" 2>&1 &
      CF_PID=$!
      for i in $(seq 1 60); do
        PUBLIC_URL="$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$CF_LOG" 2>/dev/null | tail -n1 || true)"
        if [ -n "$PUBLIC_URL" ]; then break; fi
        if ! kill -0 "$CF_PID" 2>/dev/null; then break; fi
        sleep 2
      done
      if [ -n "$PUBLIC_URL" ]; then break; fi
      warn "临时隧道第 $attempt/3 次未就绪"
      if [ "$attempt" -lt 3 ]; then sleep 2; fi
    done
    if [ -z "$PUBLIC_URL" ]; then
      warn "临时隧道重试 3 次仍未拿到公网 URL，交班换 runner"
      rotate "临时隧道未就绪"
    fi
  fi
  if [ -n "$PUBLIC_URL" ]; then printf '%s\n' "$PUBLIC_URL" > "$RUN/public-url.txt"; fi
}

tunnel_selfcheck() {
  [ -n "$PUBLIC_URL" ] || return 0
  if [ "$(http_code "http://127.0.0.1:$PORT/healthz" 5)" != "200" ]; then
    warn "本地 proxy /healthz 不通，跳过隧道自检"
    tunnel_fail=0
    return 0
  fi
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' --max-time 10 "$PUBLIC_URL/healthz" 2>/dev/null || true)"
  if [ "$code" = "200" ]; then
    tunnel_fail=0
    return 0
  fi
  tunnel_fail=$((tunnel_fail + 1))
  tunnel_selftest_fails=$((tunnel_selftest_fails + 1))
  warn "公网自检 $code（连续 $tunnel_fail/3）"
  if [ "$tunnel_fail" -ge 3 ]; then
    if [ "$cf_selfcheck_restarts" -ge 5 ]; then
      rotate "cloudflared 反复掉线（自检重启 $cf_selfcheck_restarts 次）"
    fi
    cf_selfcheck_restarts=$((cf_selfcheck_restarts + 1))
    warn "隧道连续 3 次自检失败，重启 cloudflared（第 $cf_selfcheck_restarts 次）"
    stop_proc "$CF_PID" cloudflared
    start_tunnel
    wait_public_health 90 || warn "重启后公网仍未恢复"
    tunnel_fail=0
  fi
}

wait_public_health() {
  if [ -z "$PUBLIC_URL" ]; then return 0; fi
  local deadline=$((SECONDS + ${1:-180}))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if [ -n "$CF_PID" ] && ! kill -0 "$CF_PID" 2>/dev/null; then
      warn "cloudflared 进程已退出，停止等待公网恢复"
      return 1
    fi
    if [ "$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' --max-time 10 "$PUBLIC_URL/healthz" 2>/dev/null || true)" = "200" ]; then
      note "公网已通"
      return 0
    fi
    sleep 3
  done
  return 1
}

probe_once() {
  local base="${1:-http://127.0.0.1:$PORT}"
  local max="${2:-90}"
  local out="$RUN/probe.json"
  PROBE_CODE="$(curl -sS -o "$out" -w '%{http_code}' --noproxy '*' --max-time "$max" \
    -H 'Content-Type: application/json' \
    -H 'User-Agent: zen-probe' \
    --data-binary "$PROBE_PAYLOAD" \
    --dump-header "$RUN/probe.hdr" \
    "$base/v1/chat/completions" 2>>"$RUN/probe.err" || echo 000)"
  PROBE_BODY="$(head -c 300 "$out" 2>/dev/null || true)"
  PROBE_BODY="${PROBE_BODY//$'\n'/ }"
}

verdict() {
  if [ "$PROBE_CODE" = "200" ]; then printf 'ok'; return; fi
  if [ "$PROBE_CODE" = "429" ]; then printf 'limit'; return; fi
  case "$PROBE_BODY" in
    *FreeUsageLimitError*) printf 'limit'; return ;;
  esac
  printf 'fail'
}

dump_boot_diag() {
  say "boot diagnostics: run/opencode2api.stdio.log run/proxy.stdio.log run/opencode2api.json"
  tail -n 20 "$GW_STDIO" 2>/dev/null || true
  tail -n 20 "$PX_STDIO" 2>/dev/null || true
}

say "run start pid=$$ max=${MAX_RUN}s probe_interval=${PROBE_INTERVAL}s port=$PORT zen_port=$ZEN_PORT egress_port=$EGRESS_PORT"

start_gateway
if ! wait_local_health 180; then
  dump_boot_diag
  rotate "本地 /healthz 180s 没起来"
fi

BOOT_BASE="http://127.0.0.1:$PORT"
BOOT_TRIES=3
boot_ok=0

attempt=0
while [ "$attempt" -lt "$BOOT_TRIES" ]; do
  attempt=$((attempt + 1))
  probe_once "$BOOT_BASE"
  v="$(verdict)"
  say "boot probe (local) #$attempt/$BOOT_TRIES -> $PROBE_CODE ($v)"
  case "$v" in
    ok) boot_ok=1; break ;;
    limit)
      if [ "$attempt" -lt "$BOOT_TRIES" ]; then
        warn "VPNGate 出口命中 429，尝试热切换下一个已验证节点 (第 $attempt/$BOOT_TRIES 次)..."
        try_vpngate_switch || true
        sleep 2
      else
        dump_boot_diag
        rotate "起手本地探测 429（试了 $BOOT_TRIES 次）：${PROBE_BODY:0:200}" fast
      fi
      ;;
    *)
      if [ "$attempt" -ge "$BOOT_TRIES" ]; then
        dump_boot_diag
        rotate "起手本地探测 $BOOT_TRIES 次没拿到 200（最后一次 $PROBE_CODE）"
      fi
      sleep 2
      ;;
  esac
done
if [ "$boot_ok" = "0" ]; then
  rotate "起手探测 $BOOT_TRIES 次没拿到 200（最后一次 $PROBE_CODE）"
fi
ok_count=$((ok_count + 1))
note "网关就绪（VPNGate 本地 chat 200），开始起隧道"

start_tunnel
if [ -n "$PUBLIC_URL" ]; then
  note "验证公网隧道"
  tunnel_ok=0
  t=0
  while [ "$t" -lt "$BOOT_TRIES" ]; do
    t=$((t + 1))
    code="$(http_code "$PUBLIC_URL/healthz" 10)"
    say "tunnel check #$t/$BOOT_TRIES -> $code"
    if [ "$code" = "200" ]; then tunnel_ok=1; break; fi
    sleep 3
  done
  if [ "$tunnel_ok" = "1" ]; then
    note "公网已通"
  else
    warn "公网 /healthz 没回到 200（最后一次 $code），可能是新域名/回源解析中；本地 chat 200 已就绪，继续服务"
  fi
fi
note "验证完毕，开始服务"
printf '%s\n' "$(date -u +%FT%TZ)" > "$RUN/serve-ok"


next_probe=$((SECONDS + PROBE_INTERVAL))
next_tunnel_check=$((SECONDS + 120))
gw_restarts=0
cf_restarts=0

while :; do
  sleep 15

  if [ "$SECONDS" -ge "$next_tunnel_check" ]; then
    tunnel_selfcheck
    next_tunnel_check=$((SECONDS + 60))
  fi

  if [ "$SECONDS" -ge "$MAX_RUN" ]; then
    rotate "到点交班（已跑 ${SECONDS}s）"
  fi

  if ! kill -0 "$GW_PID" 2>/dev/null || ! kill -0 "$PROXY_PID" 2>/dev/null; then
    gw_restarts=$((gw_restarts + 1))
    warn "gateway/proxy 进程没了（第 $gw_restarts 次）"
    if [ "$gw_restarts" -gt 3 ]; then rotate "gateway 反复退出"; fi
    stop_proc "$PROXY_PID" proxy
    stop_proc "$GW_PID" opencode2api
    start_gateway
    wait_local_health 120 || rotate "gateway 重启后 /healthz 不通"
  fi

  if ! kill -0 "$CF_PID" 2>/dev/null; then
    cf_restarts=$((cf_restarts + 1))
    warn "cloudflared 进程没了（第 $cf_restarts 次），重连"
    if [ "$cf_restarts" -gt 5 ]; then rotate "cloudflared 反复退出"; fi
    start_tunnel
    wait_public_health || warn "重连后公网还没通，继续等"
  fi

  if [ "$SECONDS" -ge "$next_probe" ]; then
    probe_once
    v="$(verdict)"
    case "$v" in
      ok)
        ok_count=$((ok_count + 1))
        fail_count=0
        limit_count=0
        ;;
      limit)
        limit_count=$((limit_count + 1))
        warn "周期探测 429，opencode2api 自行重试；切换 VPNGate 出口（不重启网关）..."
        try_vpngate_switch || true
        sleep 2
        probe_once
        if [ "$(verdict)" = "ok" ]; then
          say "VPNGate 换节点后本地 200 已恢复"
          ok_count=$((ok_count + 1))
          fail_count=0
          limit_count=0
        elif [ "$limit_count" -ge 2 ]; then
          rotate "连续 $limit_count 次周期探测 429" fast
        fi
        ;;
      *)
        fail_count=$((fail_count + 1))
        limit_count=0
        warn "周期探测 $PROBE_CODE（连续失败 $fail_count/3）"
        ;;
    esac
    if [ "$fail_count" -ge 3 ]; then
      rotate "连续 3 次探测非 200（最后 $PROBE_CODE）"
    fi
    next_probe=$((SECONDS + PROBE_INTERVAL))
    finish_stats
  fi
done
