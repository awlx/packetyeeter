# Scrub-mode throughput

How to measure what a scrub node (`-mode scrub`) can forward and drop, and the
reference numbers from the veth lab. See [operations.md](operations.md) for
scrub mode itself, and [scrub-hardware.md](scrub-hardware.md) for NIC choice,
tuning and the throughput model to compare results against.

## What to measure

For each NIC/CPU combination you plan to deploy, measure in packets per second
(Mpps). Bits per second say little about an XDP data path.

| Scenario | Why |
| --- | --- |
| Forwarding, 64-byte frames, 0 rules | Per-packet cost of `xdp_scrub` + `bpf_fib_lookup` + devmap redirect; the worst case for clean traffic |
| Forwarding, IMIX (e.g. 7×64, 4×594, 1×1518) | Realistic mix; shows whether PCIe/memory bandwidth or the per-packet cost limits |
| Forwarding, 4096 IPv4 rules, 32 covering the tested destination, none matching | Worst-case rule matching: every packet walks 32 rules. Target: forwarding rate drops < 30% vs 0 rules |
| Dropping, 64-byte frames (blocked source, or a matching `DROP` rule) | Attack capacity: drops never touch the inside port, so this is usually well above the forwarding rate |
| Clean traffic during a spoofed-source SYN flood | Every forwarded SYN from a new 4-tuple inserts into the shared LRU `pending_handshakes` map (500k entries); measures what the inserts cost and whether clean traffic keeps its rate |

Record forward Mpps and drop Mpps separately, per scenario, with the number of
RX queues and cores used.

### Why veth numbers are not representative

`scripts/xdp_scrub_bench.sh` measures the same scenarios on veth pairs, but:

- generator, scrubber and receiver share one host and its CPUs; the generator
  usually costs more per packet than `xdp_scrub`;
- the XDP program runs in the sending CPU's softirq, not on an RX queue fed by
  RSS, and there is no NIC DMA, descriptor ring or PCIe cost;
- veth XDP builds frames from skbs, so it has none of the native driver's
  page-recycling and batching behaviour; drivers differ widely here;
- no NIC offloads (checksum, RSS hashing, GRO) are involved.

Use veth numbers only to compare versions of the code on the same machine.

## Hardware procedure

Topology: a traffic generator with two ports. Port A sends into the scrub
node's outside interface (`-i`); port B sits on the inside network and counts
what the node forwards. Route the test destination prefix via the inside port
(and give it a static neighbour entry so every packet stays on the XDP fast
path: `ip neigh replace <dst> lladdr <port B MAC> dev <inside> nud permanent`).

Node set-up:

1. Run `yeetctl nic-check -role outside <outside>` and
   `yeetctl nic-check -role inside <inside>` and clear its warnings.
   Native XDP is required: do not use `-allow-generic`, and check that
   `ip link show <outside>` reports `xdp` rather than `xdpgeneric`. Generic
   XDP numbers say nothing about capacity.
2. Spread RX across cores: `ethtool -L <outside> combined <N>` and make sure
   the generator varies source IPs/ports so RSS uses all queues. Check
   `ethtool -S <outside>` per-queue counters.
3. Pin the NIC IRQs to cores on the NIC's NUMA node (stop `irqbalance` for the
   test, or set `/proc/irq/<n>/smp_affinity_list`), and keep the collector and
   anything else off those cores.
4. Run the collector without `-dry-run` (monitor mode forwards would-be drops,
   which changes what you measure), e.g.
   `packetyeeter-collector -mode scrub -i <outside> -inside-if <inside> -analyzer-addr <analyzer>`.
5. The per-source UDP limit (2500 pps) drops single-source UDP streams, so
   vary the source address over a large range in every profile. Do not
   allowlist the generator instead: allowlisted sources skip the per-source checks.

### TRex (stateless)

Use one TRex port per direction, e.g. port 0 → outside interface, port 1 on the
inside network.

```bash
./t-rex-64 -i                       # server
./trex-console
trex> start -f stl/udp_1pkt_simple.py -p 0 -m 100%   # minimum-size UDP
trex> start -f stl/imix.py -p 0 -m 100%
```

Copy the profiles and set the destination to an address routed via the inside
port, the destination MAC to the scrub node's outside port, and add an
`STLVmFlowVar` over the source IP (thousands of addresses) so RSS spreads the
load and the per-source UDP limit is not hit. Raise `-m` until the
port 1 RX rate stops following port 0 TX, or until TX is at line rate. The
forwarding rate is port 1 RX pps; anything lost in between is drops or ring
overflows, which the counters below tell apart.

For the drop scenario, send from a blocked source or install a matching
`DROP` rule and read the node's `drop` verdict rate (port 1 should see
nothing).

For the SYN flood, run a second stream on port 0 with random source IPs and
ports and the SYN flag (`STLVmFlowVar` on `src` and `sport`, TCP flags `S`)
next to the clean UDP stream, and compare port 1's UDP rate with and without
it.

### pktgen on a separate generator host

Without TRex, the kernel's pktgen on another Linux host connected to the
outside port works for 64-byte UDP (`samples/pktgen/pktgen_sample05_flow_per_thread.sh`
from the kernel tree, one thread per core, `-s 60`, destination MAC = the scrub
node's outside port, a source IP range). Count at the inside network's
receiver with `ip -s link` or the switch port counters. pktgen cannot do IMIX
in one run; run each size separately.

### Loading 4096 rules

Rules arrive as `COMMAND_SET_RULES` on the analyzer stream. Push them through
the analyzer's rule API (`-enable-rule-api` with `-control-client-names`, or
`-insecure-rule-api` in a lab; `yeetctl rules push`) or, in a lab
without an analyzer, run the stand-in `scripts/xdp_veth_sink <listen-addr> <fifo>` and point the
collector at it with `-analyzer-addr`; every protojson `Command` line written
to the FIFO is sent to connected collectors. `scripts/xdp_scrub_bench.sh`
generates the worst-case set: 31 rules on a covering /16 plus 4065 /32 rules
(one on the destination), each with 8 source and 8 destination port ranges and
8 source prefixes chosen so the packet passes every check except the last
source prefix. Confirm with `packetyeeter_scrub_rules_active{family="ipv4"} == 4096`
and that `packetyeeter_scrub_rule_matches_total` does not rise during the
forwarding run.

### What to read

Collector metrics (rate over the run):

- `packetyeeter_scrub_packets_total{family,verdict}`: `forward` and `drop`
  rates are the numbers to record; `slow_path` must stay near 0, otherwise
  traffic is not on the XDP path.
- `packetyeeter_scrub_slow_path_total{reason}`: why packets left the fast
  path (`no_neigh` is the usual one in tests).
- `packetyeeter_scrub_rule_matches_total{action}`: 0 for the "none matching"
  rule scenario; equal to the drop rate for the rule-drop scenario.

Kernel counters, to cross-check and to find losses outside `xdp_scrub`:

- `ethtool -S <outside>`: RX packets, `rx_xdp_*` (names vary per driver:
  `rx_xdp_drop`, `rx_xdp_redirect`, ...), and RX ring/`rx_missed`/`rx_no_buffer`
  style counters. Missed/no-buffer means the cores did not keep up.
- `ethtool -S <inside>`: `tx_xdp_*` / XDP xmit and error counters for the
  redirected frames.
- `ip -s link show <outside>` and `<inside>`: RX/TX totals and drops.
- `mpstat -P ALL 1`: softirq time per core; all RX cores at ~100% `%soft`
  means the result is CPU-bound.

## Hardware results

| NIC | CPU | Kernel | Scenario | Packet size | Rules | Forward Mpps | Drop Mpps | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| | | | | | | | | |

## Regression check

`make scrub-regress` (`scripts/scrub_regress.sh [verdicts|speed|all] [base ref]`)
compares `xdp_scrub` in the working tree with a base commit, `origin/main` by
default, on the kernel it runs on. It needs root, Linux 6.0+, clang, libbpf
headers and iproute2, and only touches a network namespace of its own.

- `verdicts` sends 280,000 generated packets (valid, malformed, fragmented,
  IPv4 and IPv6, against random rules, blocks, policies and SYN cookies)
  through both builds and fails if any verdict or output frame differs, or any
  of the counters, tracked handshakes and fingerprints. The per-source limits
  are lifted, since they depend on timing; they have their own tests. A change
  that alters verdicts on purpose fails here: check that the listed packets are
  the intended ones and say so in the PR. The new build runs a second time with
  `-scrub-route-cache`, which must not change anything either. ACK floods are
  counted by `COUNT_UNESTABLISHED` rules, and must not be treated differently with
  `-scrub-connection-count-sample`.
- `speed` measures typical and hostile traffic, including a SYN flood answered
  with SYN cookies, in alternating runs and fails if a scenario is slower by more
  than `MAX_PCT` (30) percent plus `MAX_NS` (25) ns per packet. On shared machines
  smaller differences are noise.

CI runs both on pull requests. `speed` does not block there, because hosted
runners vary too much.

## Program cost per packet

`BPF_STATS=1 ./scripts/xdp_scrub_bench.sh` also reports `xdp_scrub`'s own run
time per packet, from `kernel.bpf_stats_enabled` (`run_time_ns / run_cnt` of
the program). The sysctl is restored afterwards. This figure leaves out the
generator, the veth driver and the redirect's transmit, so it is the
code-only number to compare across versions, and the input to the model in
[scrub-hardware.md](scrub-hardware.md).

Enabling the stats adds two clock reads per packet, so pps figures from such
a run are slightly lower. Scenario `d` (one matching `DROP` rule) measures the
drop path. `COLLECTOR_ARGS` passes extra collector flags, e.g.
`COLLECTOR_ARGS="-fingerprint-interval 0"` to measure the cost of
fingerprints, or `COLLECTOR_ARGS="-scrub-syn-cookies on"` to answer the SYN
floods with cookie challenges (the `chal pps` column; the challenged SYNs
also show up as `drop pps`).

On a shared or busy host, single runs scatter widely: VM vCPUs can land on
efficiency cores. Compare medians of several runs, and A/B the two versions
in alternating runs rather than one after the other.

## veth lab reference

From `sudo ./scripts/xdp_scrub_bench.sh` (`make bench-scrub-veth`), for
regression comparison only; see above for why these are not capacity numbers.

Machine: OrbStack VM (`yeet-dev`, Ubuntu 24.04, kernel
7.0.14-orbstack, aarch64, 7 vCPUs usable) on an Apple M2 (8 cores, 24 GB).
Multi-queue veth pairs with native veth XDP; trafgen sends 64-byte-payload
UDP (106-byte frames) and 54-byte SYN frames from CPU 1 upwards; the
destination counts and drops with a tc flower filter. Median of 3 runs of 10s.

| Scenario | Sender CPUs | Clean UDP rx pps | SYN rx pps | Forward pps | Delta |
| --- | --- | --- | --- | --- | --- |
| a: no rules | 1 | 1,969,924 | 0 | 1,969,935 | reference |
| b: 4096 rules, 32 on destination, worst-case miss (8+8 port ranges pass, 8 source prefixes miss) | 1 | 1,419,685 | 0 | 1,419,233 | -28.0% vs a |
| b2: 4096 rules, 32 on destination, each misses on its destination port | 1 | 1,571,687 | 0 | 1,571,645 | -20.2% vs a |
| b3: as b, sources surround the sender (same length) | 1 | 1,221,336 | 0 | 1,220,965 | -38.0% vs a |
| b4: as b3, mixed source prefix lengths | 1 | 1,177,896 | 0 | 1,178,277 | -40.2% vs a |
| c0: clean UDP only | 3 | 5,046,497 | 0 | 5,044,348 | reference |
| c1: UDP + SYN flood from one 4-tuple, 1:3 | 3 | 1,187,925 | 3,563,543 | 4,751,480 | -5.8% vs c0 |
| c2: UDP + random-source SYN flood, 1:3 | 3 | 699,437 | 2,098,404 | 2,798,474 | -41.1% vs c1 |

Reading them:

- The sender, `xdp_scrub`, the redirect and the receiver all run on the same
  CPU, so a delta here understates how much slower `xdp_scrub` itself got.
  With 32 rules covering the destination, rules cost 20-28% when their
  sources are away from the sender (rejected on the source span) and up to
  40% when the sender sits among their sources, the most work a
  non-matching rule can cause.
- c1 vs c2 has the same packet mix; the only difference is that every SYN in c2
  is a new 4-tuple and inserts into the shared LRU `pending_handshakes` map
  (full at 500k entries within a second, so each insert also evicts). That
  costs about 40% of the forwarding rate on 3 CPUs, and clean traffic sharing
  those CPUs loses the same share.

## Connection tracking

Measured on 2026-12-25 on a Ryzen 7 3800X (Debian, kernel 6.12.122, x86-64),
veth pairs with native XDP and `-scrub-connections 262144`, while other work
kept a few of the 16 CPUs busy. Not measured: a hardware NIC, and kernels
older than 6.12.

Memory: the three maps take 82 MiB (`memlock` in `/proc/PID/fdinfo`: 32 MiB
for the remembered packets, 22 MiB for IPv4 and 28 MiB for IPv6 connections).
With the flag at 0 they take next to nothing.

Time of `xdp_scrub` per packet, median of 3 runs of 6 s with 3 sender CPUs:

    sudo BPF_STATS=1 SCENARIOS="e0 e1 e2 e3 e4" \
      COLLECTOR_ARGS="-scrub-connections 262144" ./scripts/xdp_scrub_bench.sh

| Scenario | ns per packet |
| --- | --- |
| e3: packets of a known connection, no rule | 493 |
| e4: the same with `DROP_UNESTABLISHED`, all forwarded | 658 |
| e0: random ACK flood, no rule, all forwarded | 751 |
| e1: the same with `COUNT_UNESTABLISHED` | 1105 |
| e2: the same with `DROP_UNESTABLISHED`, all dropped | 593 |

Without the flag, the version before this feature and this one took 486 and
485 ns (a), 492 and 506 ns (c0), and 480 and 494 ns (e3). Runs of `e0`, where
nearly every packet brings a new fingerprint bucket, scatter from 720 to 925 ns.

What of `e1` is counting and what forwarding, measured on 2026-12-31 on a 4 vCPU
cloud VM (Xeon, 2.1 GHz, kernel 6.18), IPv4, ACKs with random sources, source
ports and sequence numbers on 4 CPUs. The program ran through
`BPF_PROG_TEST_RUN`: the time includes the route lookup, but not the driver
that receives and sends the packet, so forwarding costs more on a real card. ns
per packet, best of 5 runs, without the packet generator:

| Rule | Fingerprints on | Fingerprints off |
| --- | --- | --- |
| none, forwarded | 473 | 158 |
| `COUNT_UNESTABLISHED`, forwarded | 629 | 598 |
| `DROP_UNESTABLISHED`, dropped | 396 | 364 |

A counting rule adds 440 ns to the 158 ns of a forwarded packet, so most of the
time goes into counting. With fingerprints on, part of that is hidden: without the
rule each random source takes a fingerprint bucket of its own, with it they share
one.

The same test with `-scrub-connection-count-sample`, in a later run:

| Rule, sampling | Fingerprints on | Fingerprints off |
| --- | --- | --- |
| `COUNT_UNESTABLISHED`, 1 (all) | 601 | 659 |
| `COUNT_UNESTABLISHED`, 16 | 344 | 297 |
| `COUNT_UNESTABLISHED`, 64 | 242 | 291 |

Runs on this VM scatter by up to 30%, so 16 and 64 are hardly apart. Packets that
are not judged also skip the fingerprint, which is part of the saving.
`make scrub-regress` measures the same flood (`ack-flood-*`); its second table
uses a sampling rate of 16.

On a hardware NIC, measured on 2026-12-31: Ryzen 7 3800X with 8 cores and SMT off,
ConnectX-5 with native XDP, kernel 6.12.123, half IPv4 and half IPv6, 70% random
ACKs and 30% clean UDP of mixed sizes. Flags: `-scrub-connections 262144
-fingerprint-sample 64 -scrub-route-cache -scrub-syn-cookies auto`. The time is
that of the program alone, one sample of 3 s; the rest are three readings of 10 s
for each round. At 10.9 Mpps:

| Rule | Rounds | ns per packet | Cores busy | Missed by the card in 10 s | Clean packets lost |
| --- | --- | --- | --- | --- | --- |
| none, forwarded | 1 | 338 | 55 to 65% | 0 | 0.017% |
| `COUNT_UNESTABLISHED` | 2 | 562, 564 | 93 to 98% | 118,000 to 237,000 | 0.22% |
| the same, `-scrub-connection-count-sample 16` | 2 | 385, 387 | 63 to 74% | 0 to 1,503 | 0.014%, 0.021% |
| `DROP_UNESTABLISHED`, dropped | 1 | 459 | 68 to 75% | 0 | 0.019% |

The sampled count of `unestablished` packets was within 0.1% of the ACKs sent.
At 16.3 Mpps all cores were full in every case, one round each:

| Rule | ns per packet | Handled, Mpps | Clean packets lost |
| --- | --- | --- | --- |
| none, forwarded | 342 | 16.0 | 6.0% |
| `COUNT_UNESTABLISHED` | 573 | 11.1 | 31.3% |
| the same, `-scrub-connection-count-sample 16` | 385 | 14.9 | 8.9% |
| `DROP_UNESTABLISHED`, dropped | 484 | 13.8 | 15.2% |

So counting is the main cost here too. With sampling the node still loses packets
at that rate, as it does without any rule. The flood had no real connections in
it.

How many connections lose a packet with sampling was measured on 2027-01-01 on the
same machine, now with kernel 7.3.8: 7.6 Mpps of random ACKs, half IPv4 and half
IPv6, and 3.3 Mpps of clean UDP, with `-scrub-connections 262144` and
`-scrub-connection-count-sample 16`. Linux clients sent a 100-byte request every
5 s on connections that were already open. After 60 s of counting, 616 of 900 of
them (three runs) lost a packet when dropping began. 615 went on after a
retransmission, usually about 0.2 s and at most 0.42 s later. One got no answer for
30 s; why is not known, but the flood was above the default
`-scrub-connection-flood-pps` of 4,000,000.
[How long to count](operations.md#cost-of-counting) explains why slow connections
are learned late.

Three sampling rates were compared on 2027-01-02 on the same machine and kernel,
with the same rate of random ACKs, 60 s of counting and
`-scrub-connection-flood-pps 16000000`, so 16,777,216 packets are remembered. Each
connection was already open and sent one request at the given interval. The numbers
are the lowest and highest of three runs:

| `-scrub-connection-count-sample` | 1 (all) | 4 | 16 |
| --- | --- | --- | --- |
| Lost a packet when dropping began, of 200 with a request every second | 3 to 28 | 0 | 0 to 2 |
| the same, of 300 with one every 5 s | 2 to 4 | 11 to 26 | 156 to 165 |
| the same, of 500 with one every 30 s | 0 | 374 to 440 | 461 to 492 |
| Clean packets lost while counting | 2.7 to 8.4% | 0.06 to 0.09% | 0.07 to 0.08% |

No connection broke. The table was four times as large as on the day before, so the
two days cannot be compared directly. With every packet counted, all of these
connections should have been learned. That some still lost a packet is probably due
to the node, which was losing clean packets too, but this was not examined.

Connections that are open when the rule comes, during a flood of 450,000
random ACKs per second to the same address and port
(`scripts/xdp_scrub_open_conns.sh`; Linux clients, round trip below 1 ms):

| Connections | First rule | Broken | First request after dropping began | Later requests over 100 ms |
| --- | --- | --- | --- | --- |
| 1000, a request every second | drop at once | 0 | median 208 ms, longest 215 ms | 0 of 15,049 |
| 1000, a request every 10 s | drop at once | 0 | median 208 ms, longest 216 ms | 0 of 3,115 |
| 100, a request every 10 ms | drop at once | 0 | median 213 ms, longest 216 ms | 0 of 146,259 |
| 1000, a request every second | count for 10 s, then drop | 0 | median 0.2 ms, longest 6.6 ms | 0 of 15,059 |
| the same with `-scrub-connections 16384` | count for 10 s, then drop | 0 | median 0.3 ms, longest 23 ms | 0 of 15,069 |

The rows with 16,384 ran before the table of single packets had a size of its
own (`-scrub-connection-flood-pps`), with 262,144 packets in it. That was too
small for a larger flood. The same script on another machine (arm64 VM, kernel
7.3, 1000 connections, a request every second, dropping at once):

| Flood | `-scrub-connections` | Packets remembered | Broken |
| --- | --- | --- | --- |
| 1.5 Mpps | 16384 | 262,144 (before) | 345 |
| 1.4 Mpps | 16384 | 4,194,304 (default now) | 0 |
| 450 kpps | 262144 | 4,194,304 (default now) | 0 |

The 0.2 s are the first retransmission of Linux. A client farther away waits
for its own retransmission timeout, usually its round trip plus 0.2 s.
