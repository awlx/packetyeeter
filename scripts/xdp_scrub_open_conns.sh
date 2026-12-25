#!/usr/bin/env bash
# xdp_scrub_open_conns.sh — what a DROP_UNESTABLISHED rule does to TCP
# connections that were open before it. Informational, not pass/fail.
#
#   src ns (clients, trafgen) ──veth── scrub ns (collector) ──veth── dst ns (echo server)
#
# Opens CONNS connections that each send a small request every INTERVAL
# seconds, floods the server's address with random ACKs, installs the rule
# in the middle of it, and prints how long the requests took before and after
# and how many connections broke. LEARN seconds of COUNT_UNESTABLISHED come
# first (0: straight to dropping).
#
# Requires root, the eBPF toolchain, curl, python3, ethtool, tc and trafgen:
#   sudo CONNS=1000 INTERVAL=1 FLOOD_PPS=1000000 LEARN=0 ./scripts/xdp_scrub_open_conns.sh
# TRACK sets -scrub-connections (default 262144), GEN_CPUS the trafgen workers.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONNS="${CONNS:-1000}"; INTERVAL="${INTERVAL:-1}"; FLOOD_PPS="${FLOOD_PPS:-1000000}"
LEARN="${LEARN:-0}"; TRACK="${TRACK:-262144}"; GEN_CPUS="${GEN_CPUS:-2}"; HOLD="${HOLD:-15}"
T="$(printf '%04x' $((RANDOM % 65536)))"
S="yeetosrc_$T"; C="yeetoscr_$T"; D="yeetodst_$T"
W="$(mktemp -d /tmp/yeet-open-conns.XXXXXX)"
PIDS=(); GEN=""
cleanup() {
  if [[ -n "$GEN" ]]; then
    kill -TERM -- "-$GEN" 2>/dev/null || true
    for _ in $(seq 100); do pgrep -g "$GEN" >/dev/null || break; sleep 0.1; done
  fi
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  for n in "$S" "$C" "$D"; do ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$W"
}
trap cleanup EXIT
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }

make -C "$REPO" bpf >/dev/null
( cd "$REPO" && go build -o "$W/collector" ./cmd/collector && go build -o "$W/sink" ./scripts/xdp_veth_sink )
for n in "$S" "$C" "$D"; do ip netns add "$n"; ip -n "$n" link set lo up; done
mq="numtxqueues 4 numrxqueues 4"
ip link add src0 netns "$S" $mq type veth peer name out0 netns "$C" $mq
ip link add in0 netns "$C" $mq type veth peer name dst0 netns "$D" $mq
ip -n "$S" addr add 10.202.1.2/24 dev src0; ip -n "$C" addr add 10.202.1.1/24 dev out0
ip -n "$C" addr add 10.202.2.1/24 dev in0; ip -n "$D" addr add 10.202.2.2/24 dev dst0
ip -n "$S" link set src0 up; ip -n "$C" link set out0 up; ip -n "$C" link set in0 up; ip -n "$D" link set dst0 up
ip -n "$S" route add default via 10.202.1.1; ip -n "$D" route add default via 10.202.2.1
ip netns exec "$C" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.out0.rp_filter=0
ip netns exec "$D" ethtool -K dst0 gro on >/dev/null
# XDP drops frames with a partial checksum or larger than the MTU, which
# only exist because the clients share this host's kernel.
ip netns exec "$S" ethtool -K src0 tx off tso off gso off >/dev/null
ip -n "$C" neigh replace 10.202.2.2 lladdr "$(ip netns exec "$D" cat /sys/class/net/dst0/address)" dev in0 nud permanent
# The flood that passes must not load the server's TCP stack, only be counted.
ip netns exec "$D" tc qdisc add dev dst0 clsact
ip netns exec "$D" tc filter add dev dst0 ingress pref 1 protocol ip flower src_ip 10.202.1.2 action pass
ip netns exec "$D" tc filter add dev dst0 ingress pref 2 protocol ip flower ip_proto tcp action drop

mkfifo "$W/cmds"; exec 3<>"$W/cmds"
ip netns exec "$C" "$W/sink" 127.0.0.1:59998 "$W/cmds" >"$W/sink.log" 2>&1 & PIDS+=($!)
sleep 0.5
ip netns exec "$C" "$W/collector" -mode scrub -i out0 -inside-if in0 -metrics-addr 127.0.0.1:2112 -socket "" \
  -analyzer-addr 127.0.0.1:59998 -scrub-connections "$TRACK" >"$W/collector.log" 2>&1 & PIDS+=($!)
for _ in $(seq 100); do
  [[ "$(ip netns exec "$C" curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:2112/readyz || true)" == 200 ]] && break
  sleep 0.2
done
grep -o "Tracking connections.*" "$W/collector.log" || { tail "$W/collector.log"; exit 1; }

cat >"$W/echo.py" <<'EOF'
import asyncio
async def serve(r, w):
    try:
        while d := await r.read(4096):
            w.write(d); await w.drain()
    except OSError: pass
    w.close()
async def main():
    async with await asyncio.start_server(serve, "10.202.2.2", 80, backlog=4096) as s: await s.serve_forever()
asyncio.run(main())
EOF
cat >"$W/clients.py" <<'EOF'
import asyncio, random, sys, time
n, interval, out = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
log = open(out, "w", buffering=1)
async def one(i):
    r, w = await asyncio.open_connection("10.202.2.2", 80)
    print("open", file=log)
    await asyncio.sleep(random.random() * interval)
    while True:
        t = time.time()
        try:
            w.write(b"x" * 100); await w.drain()
            await asyncio.wait_for(r.readexactly(100), 30)
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError) as e:
            print("broken", t, type(e).__name__, file=log); return
        print("rtt", t, time.time() - t, i, file=log)
        await asyncio.sleep(max(0, interval - (time.time() - t)))
async def main():
    await asyncio.gather(*(one(i) for i in range(n)))
asyncio.run(main())
EOF
ulimit -n 65536
ip netns exec "$D" python3 "$W/echo.py" & PIDS+=($!)
sleep 1
ip netns exec "$S" python3 "$W/clients.py" "$CONNS" "$INTERVAL" "$W/rtt" & PIDS+=($!)
for _ in $(seq 100); do [[ "$(grep -c open "$W/rtt" || true)" == "$CONNS" ]] && break; sleep 0.2; done
sleep 3

if (( FLOOD_PPS > 0 )); then
  echo "{ eth(da=$(ip netns exec "$C" cat /sys/class/net/out0/address), sa=$(ip netns exec "$S" cat /sys/class/net/src0/address)), ipv4(saddr=drnd(), daddr=10.202.2.2, ttl=64), tcp(sp=drnd(), dp=80, ack, seq=drnd(), ackseq=drnd(), win=64240) }" >"$W/flood.cfg"
  setsid ip netns exec "$S" trafgen -o src0 -i "$W/flood.cfg" -P "$GEN_CPUS" -b "${FLOOD_PPS}pps" -C >/dev/null 2>&1 & GEN=$!
  sleep 4
fi
EXP=$(date -u -d '+1 hour' +%FT%TZ)
rule() { # ACTION
  printf '{"type":"COMMAND_SET_RULES","rules":{"replace":true,"upsert":[{"id":"e","dstPrefix":"10.202.2.2/32","protocols":[6],"action":"RULE_ACTION_%s_UNESTABLISHED","expiresAt":"%s"}]}}\n' "$1" "$EXP" >&3
}
metric() { ip netns exec "$C" curl -s http://127.0.0.1:2112/metrics | awk -v n="packetyeeter_scrub_connection_packets_total{event=\"$1\",family=\"ipv4\"}" '$1 == n {print $2}'; }
LEARN_AT=$(date +%s.%N)
if (( LEARN > 0 )); then rule COUNT; sleep "$LEARN"; echo "after ${LEARN}s of counting: known connections admitted: $(metric admitted)"; fi
rule DROP; DROP_AT=$(date +%s.%N)
sleep 1; a=$(metric unestablished); t0=$(date +%s.%N)
sleep "$HOLD"; b=$(metric unestablished); t1=$(date +%s.%N)
python3 - "$W/rtt" "$LEARN_AT" "$DROP_AT" "$CONNS" "$a" "$b" "$t0" "$t1" "$(metric admitted)" <<'EOF'
import sys
f, learn, drop, n, a, b, t0, t1, adm = sys.argv[1], *map(float, sys.argv[2:])
before, first, later, broken, seen = [], [], [], 0, set()
for l in open(f):
    w = l.split()
    if w[0] == "broken": broken += 1
    if w[0] != "rtt": continue
    t, d, i = float(w[1]), float(w[2]), w[3]
    if t < learn: before.append(d)
    elif t >= drop:
        (later if i in seen else first).append(d); seen.add(i)
def s(x):
    x.sort()
    return f"median {x[len(x)//2]*1e3:7.1f} ms  p99 {x[int(len(x)*.99)]*1e3:7.1f} ms  max {x[-1]*1e3:7.1f} ms  over 100 ms: {sum(v>.1 for v in x)} of {len(x)}" if x else "none"
print(f"flood dropped: {(b-a)/(t1-t0):,.0f} pps; packets admitted: {adm:.0f}; connections: {n:.0f}, broken {broken}, no answer since the rule: {n-broken-len(seen):.0f}")
print("requests before the rule:     ", s(before))
print("first request after dropping: ", s(first))
print("later requests:               ", s(later))
EOF
