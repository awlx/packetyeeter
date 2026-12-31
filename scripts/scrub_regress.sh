#!/usr/bin/env bash
# Compares xdp_scrub of the working tree with a base commit, on this kernel:
#   verdicts  every packet of a fixed corpus must get the same verdict and come
#             out as the same frame;
#   speed     no traffic scenario may get slower by more than MAX_PCT percent
#             plus MAX_NS nanoseconds per packet.
# The verdicts are compared again with -scrub-route-cache, and with
# -scrub-handshake-min-syns 24 -fingerprint-drop-sample 16
# -scrub-connection-count-sample 16, which changes what is recorded but must not
# change a verdict. The speed is measured with the collector's defaults and with
# these three flags. It also runs
# TestScrubHandshakeSample, TestScrubHandshakeGate, TestScrubTuneHandshakes and
# TestScrubRouteCache, which need the same network setup.
# With YEET_REGRESS_EXACT_TOTALS=1 set, the working tree runs with
# -fingerprint-exact-totals throughout.
# Both sides run through BPF_PROG_TEST_RUN, so no traffic generator is needed
# and nothing outside a private network namespace is touched. The speed numbers
# compare two builds on one machine; they are not capacity figures.
#
#   sudo -E ./scripts/scrub_regress.sh [verdicts|speed|all] [base ref]
#
# Needs root, Linux 6.0+, clang, libbpf headers, iproute2 and Go. Regression
# checks compile the current scrub_regress_e2e_test.go against the base commit.
set -euo pipefail

WHAT=${1:-all}
BASE=${2:-origin/main}
MAX_PCT=${MAX_PCT:-30}
MAX_NS=${MAX_NS:-25}
ROUNDS=${ROUNDS:-3}

case $WHAT in verdicts | speed | all) ;; *) echo "usage: $0 [verdicts|speed|all] [base ref]" >&2; exit 2 ;; esac
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
WORK=$(mktemp -d)
NS=yeet-regress-$$
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$ROOT"

cleanup() {
  ip netns del "$NS" 2>/dev/null || true
  git worktree remove --force "$WORK/base" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

log() { echo "==> $*"; }

BASE_SHA=$(git rev-parse --verify "$BASE^{commit}")
log "base $BASE_SHA"
git worktree add --detach --quiet "$WORK/base" "$BASE_SHA"
cp pkg/collector/scrub_regress_e2e_test.go "$WORK/base/pkg/collector/"

build() { # TREE NAME
  log "building $2"
  make -C "$1" -B pkg/collector/ebpf/c/protector.bpf.o >"$WORK/$2.log" 2>&1 || { cat "$WORK/$2.log" >&2; exit 1; }
  (cd "$1" && go test -tags e2e_ebpf -c -o "$WORK/$2.test" ./pkg/collector)
}
build "$WORK/base" base
build "$ROOT" new
clang -O2 -g -target bpf -I"/usr/include/$(uname -m)-linux-gnu" \
  -c pkg/collector/testdata/pktgen.bpf.c -o "$WORK/pktgen.o"

ip netns add "$NS"
in_ns() { ip netns exec "$NS" "$@"; }
in_ns ip link set lo up
in_ns ip link add outside type veth peer name gen
in_ns ip link add inside type veth peer name dst
# The far ends stay silent: router solicitations and MLD reports would be counted
# on the ports under test.
for i in gen dst; do
  if in_ns test -e "/proc/sys/net/ipv6/conf/$i/disable_ipv6"; then
    in_ns sh -c "echo 1 >/proc/sys/net/ipv6/conf/$i/disable_ipv6"
  fi
done
for i in outside gen inside dst; do in_ns ip link set "$i" up; done
in_ns ip addr add 10.99.0.1/24 dev outside
in_ns ip addr add 10.98.0.1/24 dev inside
in_ns ip neigh replace 10.98.0.2 lladdr 02:00:00:00:00:09 dev inside nud permanent
in_ns ip route add 198.18.0.0/16 via 10.98.0.2
in_ns sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward; echo 1 >/proc/sys/net/ipv4/conf/outside/forwarding'
if in_ns test -e /proc/sys/net/ipv6/conf/all/forwarding; then
  in_ns sh -c 'echo 1 >/proc/sys/net/ipv6/conf/all/forwarding'
  in_ns ip -6 addr add 2001:db8:99::1/64 dev outside nodad
  in_ns ip -6 addr add 2001:db8:98::1/64 dev inside nodad
  in_ns ip -6 neigh replace 2001:db8:98::2 lladdr 02:00:00:00:00:09 dev inside nud permanent
  in_ns ip -6 route add 2001:db8:18::/48 via 2001:db8:98::2
else
  log "no IPv6 on this kernel: IPv6 packets are compared, but none is forwarded"
fi
# A test skipped because its name or environment changed must not look like a pass.
run() { # NAME TEST [ENV=VALUE...]
  in_ns env YEET_REGRESS_OUTSIDE=outside YEET_REGRESS_INSIDE=inside YEET_REGRESS_PKTGEN="$WORK/pktgen.o" \
    YEET_REGRESS_TRACE="$WORK/$1.trace" YEET_REGRESS_SPEED="$WORK/$1.speed" "${@:3}" \
    "$WORK/$1.test" -test.v -test.run "^$2\$" >"$WORK/$1.log" 2>&1 || { tail -40 "$WORK/$1.log" >&2; echo "$2 failed on $1" >&2; exit 1; }
  grep -q "^--- PASS: $2 " "$WORK/$1.log" || { tail -40 "$WORK/$1.log" >&2; echo "$2 did not run on $1" >&2; exit 1; }
}

compare_traces() { # LABEL
  local n
  n=$(grep -c verdict= "$WORK/new.trace")
  if diff "$WORK/base.trace" "$WORK/new.trace" >"$WORK/diff"; then
    echo "PASS $1: $n packets, all identical"
  else
    echo "FAIL $1: $(grep -c '^>' "$WORK/diff") of $(wc -l <"$WORK/new.trace") lines differ; first ones (< base, > new):"
    head -20 "$WORK/diff"
    status=1
  fi
}

status=0
if [[ $WHAT != speed ]]; then
  log "checking handshake sampling, the handshake gate and the route cache"
  run new TestScrubHandshakeSample
  grep -E '^ *--- ' "$WORK/new.log"
  run new TestScrubHandshakeGate
  grep -E '^ *--- ' "$WORK/new.log"
  run new TestScrubTuneHandshakes
  grep -E '^ *--- ' "$WORK/new.log"
  run new TestScrubRouteCache
  grep -E '^ *--- ' "$WORK/new.log"
  log "comparing verdicts"
  run base TestScrubRegressTrace
  run new TestScrubRegressTrace
  compare_traces verdicts
  rm "$WORK/new.trace"
  run new TestScrubRegressTrace YEET_REGRESS_ROUTE_CACHE=1
  compare_traces "verdicts with the route cache"
  rm "$WORK/new.trace"
  run new TestScrubRegressTrace YEET_REGRESS_SAMPLING=1
  # Entries of the handshake maps and fingerprint totals differ on purpose.
  sed -i -E '/ (entries of map|fingerprints) /d' "$WORK/base.trace" "$WORK/new.trace"
  compare_traces "verdicts with less flood recording"
fi

compare_speeds() { # LABEL BASE_FILE NEW_FILE
  awk -v label="$1" -v pct="$MAX_PCT" -v slack="$MAX_NS" '
    { side = FILENAME == ARGV[1] ? "base" : "new"
      if (!((side, $1) in best) || $2 < best[side, $1]) best[side, $1] = $2
      if (!($1 in seen)) { seen[$1] = 1; order[++n] = $1 } }
    END {
      printf "%-24s %9s %9s %8s\n", "ns/packet (net)", "base", "new", "change"
      for (i = 1; i <= n; i++) {
        c = order[i]
        if (c ~ /^control/) continue
        # The generator does more work for some scenarios, which then have their own control.
        ctl = ("control-" c) in seen ? "control-" c : "control"
        b = best["base", c] - best["base", ctl]; v = best["new", c] - best["new", ctl]
        bad = v > b * (1 + pct / 100) + slack
        printf "%-24s %9.0f %9.0f %+7.0f%%%s\n", c, b, v, (v / b - 1) * 100, bad ? "  SLOWER" : ""
        failed += bad; cases++
      }
      if (!cases) { print "FAIL " label ": no results"; exit 1 }
      print (failed ? "FAIL" : "PASS") " " label ": " failed + 0 " of " cases " scenarios slower than allowed (" pct "% + " slack " ns)"
      exit failed > 0
    }' "$2" "$3" || status=1
}

if [[ $WHAT != verdicts ]]; then
  # Alternate the two sides so a slow phase of the machine hits both.
  for ((r = 1; r <= ROUNDS; r++)); do
    log "measuring speed, round $r of $ROUNDS"
    run base TestScrubRegressSpeed
    run new TestScrubRegressSpeed
    run base TestScrubRegressSpeed YEET_REGRESS_SAMPLING=1 YEET_REGRESS_SPEED="$WORK/base-sampling.speed"
    run new TestScrubRegressSpeed YEET_REGRESS_SAMPLING=1 YEET_REGRESS_SPEED="$WORK/new-sampling.speed"
  done
  compare_speeds speed "$WORK/base.speed" "$WORK/new.speed"
  compare_speeds "speed with less flood recording" "$WORK/base-sampling.speed" "$WORK/new-sampling.speed"
fi
exit $status
