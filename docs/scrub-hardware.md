# Scrub-mode hardware: NICs, drivers and expected throughput

Which NICs and drivers suit a scrub node (`-mode scrub`), how fast `xdp_scrub`
should run on them, and how to tune the host. The throughput figures are a
**model**, built from published XDP measurements and the per-packet cost of
`xdp_scrub` measured in the veth lab. Measure on the real hardware before
relying on them ([scrub-throughput.md](scrub-throughput.md)), and record the
results there.

`yeetctl nic-check <iface>` runs the checks below on a host and prints the
model's prediction for its driver.

## Summary

- **Clean forwarding:** about **2.5–5 Mpps per core** on mlx5/ice/i40e-class
  NICs, falling to **1.3–2.6 Mpps per core** with 4096 rules whose
  destinations cover the traffic.
- **Dropping (matched rule):** about **4–11 Mpps per core**.
- **Random-source SYN flood (forwarded):** about **1–2 Mpps per core**.
- **Line rate at 64-byte frames:**
  - 10 GbE (14.9 Mpps): 3–6 cores.
  - 25 GbE (37.2 Mpps): 8–15 cores.
  - 100 GbE (148.8 Mpps): out of reach for one host's CPUs and for most
    NICs' own packet-rate limits.
- **Line rate at IMIX:**
  - 25 GbE: 2–4 cores.
  - 100 GbE (32.7 Mpps): 7–13 cores for clean traffic.
- **Q-3 starting target** (mlx5 or ice), to confirm on hardware:
  - a 25 GbE node forwards IMIX at line rate with 4096 rules on at most 8
    cores;
  - it drops 64-byte traffic matching rules at 25 GbE line rate (37 Mpps) on
    at most 8 cores;
  - it forwards at least 3 Mpps of clean 64-byte traffic per core with no
    rules.

  Below these figures, the node or its tuning is wrong. Above them, the
  model was pessimistic.
- **NICs to test first:** NVIDIA ConnectX-6 Dx/ConnectX-7 (`mlx5_core`) and
  Intel E810 (`ice`). They are the only families with every XDP feature
  scrub mode can use, plus hardware drop filters (used by
  [`-scrub-hw-predrop`](#design-nic-hardware-pre-drop-of-flowspec-like-rules) on
  `mlx5_core` only).
- **To avoid:**
  - generic (skb) XDP;
  - mlx4 or nfp as the inside port;
  - virtual functions without XDP (`iavf`, `ixgbevf`).

## Driver capability matrix

Mainline as of 7.3-rc5, read from the driver sources (`xdp_features`
assignments and `xdp_metadata_ops` tables); "since" is the first release with
the feature. Distribution kernels backport selectively, so ask the running
kernel: `yeetctl nic-check` reads the netdev netlink family (Linux 6.3+).

Scrub mode needs, on the **outside** port, native XDP with `XDP_REDIRECT`
("redir"), and on the **inside** port `ndo_xdp_xmit` ("xmit", the redirect
target). Many drivers only advertise xmit while an XDP program is attached to
the port, which is why the collector attaches `xdp_pass_inside` there.

| Driver (NIC) | Native XDP | redir | xmit | Multi-buffer (RX_SG) | AF_XDP zero-copy | RX metadata kfuncs | Scrub roles |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `mlx5_core` (ConnectX-4…7, BlueField) | 4.9 | yes | yes, with prog | yes (5.18; striding RQ ~6.4) | yes (5.3) | hash, timestamp, vlan (6.3/6.8) | both |
| `mlx4_en` (ConnectX-3) | 4.8 | yes | **no** | no | no | hash, timestamp | outside only |
| `ice` (E810) | 5.5 | yes | yes, with prog | yes (6.3) | yes (5.5) | hash, timestamp, vlan (6.8) | both |
| `i40e` (X710/XL710/XXV710) | 4.13 | yes | yes, with prog | yes (6.4) | yes (4.20) | none | both |
| `ixgbe` (82599/X520/X540/X550) | 4.12 | yes | yes, with prog | no | yes (4.20) | none | both |
| `igb` / `igc` (I210/I350, I225/I226) | 5.10 / 5.13 | yes | yes, with prog | no | igb 6.14, igc 5.14 | igc: hash, timestamp (6.5) | both (1 GbE) |
| `bnxt_en` (NetXtreme-C/E) | 4.11 | yes | yes, with prog | yes (5.19) | no | hash (7.1) | both |
| `sfc` (Solarflare/AMD X2) | 5.5 | yes | yes | no | no | none | both |
| `qede` (QLogic FastLinQ) | 4.10 | yes | yes (5.9) | no | no | none | both; driver orphaned |
| `idpf` (Intel IPU/E2000) | 6.18 | yes | yes | yes | yes | hash (6.18), timestamp (7.0) | both |
| `ena` (AWS) | 5.6 | yes | yes (5.11) | no (upstream) | no (upstream) | none | both |
| `gve` (Google gVNIC) | 6.4 | yes | yes | no | yes (6.4) | timestamp (6.19) | both |
| `mana` (Azure) | 5.17 | yes | yes (6.0) | no | no | none | both |
| `virtio_net` | 4.10 | yes | yes, with prog | yes (6.3) | yes (6.11) | hash (6.10, with device hash report) | both (labs, VMs) |
| `veth` | 4.14 | yes | yes, peer with prog or GRO | yes (5.18) | no | hash, timestamp, vlan | lab only |
| `nfp` (Netronome Agilio) | 4.10 | some firmware | **no** | no | yes (NFD3) | none | outside only; driver in odd-fixes |
| `ixgbevf` | 4.17 | **no** | no | no | no | none | none |
| `iavf` | **none** | – | – | – | – | – | none (generic only) |
| `r8169` (Realtek, lab host) | **none** | – | – | – | – | – | none (generic only) |

Other notes:

- **Hardware XDP offload** (`xdpoffload`) exists only in `nfp`, which is in
  maintenance. Do not plan on it. NIC hardware filtering is done with tc flower
  instead (see [hardware pre-drop](#design-nic-hardware-pre-drop-of-flowspec-like-rules)).
- **Single-buffer MTU.** Without multi-buffer support, native XDP refuses
  MTUs above about one page minus headroom:

  | Driver | Max MTU |
  | --- | --- |
  | `i40e`/`ice` | 3046 |
  | `mlx5`, upstream `ena` | ~3498 |
  | `virtio_net` | ~3506 |

  `xdp_scrub` is a single-buffer program (no `xdp.frags`), so scrub ports must
  stay at or below these MTUs (1500 is fine) even on drivers that support
  multi-buffer.
- **LRO and HW-GRO** must be off. `mlx5`, `ixgbe` and `virtio_net` refuse
  native XDP otherwise.

## Performance model

### Formula

Per packet, one core spends:

```
t = t_drv_rx              driver RX, descriptor and page recycling, XDP dispatch
  + t_bpf × s             xdp_scrub itself (measured), scaled to the server CPU
  + t_drv_tx              redirect: devmap enqueue, bulk flush, TX descriptor, completion
                          (forwarded packets only)
per-core Mpps = 1000 / t[ns]
```

- `t_drv_rx` = 1 / (published per-core `XDP_DROP` rate with a trivial
  program).
- `t_drv_tx` = 1 / (published per-core devmap `XDP_REDIRECT` rate) −
  `t_drv_rx`.
- `t_bpf` is `xdp_scrub`'s own run time from `kernel.bpf_stats_enabled`. It
  includes `bpf_fib_lookup` and all map lookups, but not the devmap flush,
  which runs after the program returns.

### Driver inputs

Independent measurements unless marked [vendor].

| Driver | XDP_DROP / core | devmap REDIRECT / core | `t_drv_rx` | `t_drv_tx` |
| --- | --- | --- | --- | --- |
| mlx5 (CX-5, Xeon E5-1650 v4 3.6 GHz) | 24 Mpps [1]; CX-6 Dx 20–32 Mpps depending on kernel [6][5, vendor] | 8.65 Mpps [2]; 8.4 Mpps on 5.6 [3]; 7 Mpps at 2.5 GHz [vendor, 4] | 31–50 ns | 60–100 ns |
| i40e / ixgbe (E5-1650 v4, retpoline) | ixgbe 10.1 Mpps with KPTI+retpoline [7] | 6.7 / 6.9 Mpps [8] | 45–100 ns | 50–110 ns |
| ice, bnxt_en | no published XDP rates | – | assumed like i40e | assumed like i40e |
| ena, gve, virtio_net | no published XDP rates | – | 80–200 ns (assumed) | 100–400 ns (assumed) |

### Cross-checks

- **Generic XDP** costs about 39 ns more per packet than native on mlx5
  (8.15 vs 19.8 Mpps drop [9]), on top of the skb allocation that native XDP
  avoids. For a forwarding program the difference is larger, because the
  redirect goes through `dev_queue_xmit`.
- **`xdp_fwd`**, i.e. `bpf_fib_lookup` plus devmap redirect with nothing else,
  runs at 5.2–5.4 Mpps per core on the CX-5 testbed (~190 ns) [2]. With a full
  BGP table (752k routes) it drops to 3.45 Mpps (~290 ns). `xdp_scrub` must
  come in below that rate.

  A scrub node normally has a handful of routes. Keep it that way: a full
  table on the node costs about 100 ns per packet in `bpf_fib_lookup` alone.

### Measured xdp_scrub cost

`BPF_STATS=1 ./scripts/xdp_scrub_bench.sh`: OrbStack VM on an Apple M2,
kernel 7.0, IPv4, 64-byte UDP payload. The values are medians, with the
fastest and slowest runs in brackets.

| Scenario | `xdp_scrub` ns/packet | Runs |
| --- | --- | --- |
| a: forward, no rules | 106 (94–122) | 11 |
| b: forward, 4096 rules, 32 on the destination, worst-case miss | 318 (282–350) | 5 |
| d: drop by a matching DROP rule | 67 (60–85) | 9 |
| c1, 1 CPU: 1 UDP : 3 SYN from one 4-tuple | 133 (125–134) | 4 |
| c2, 1 CPU: 1 UDP : 3 SYN from random sources | 440 (394–515) | 4 |
| c2, 3 CPUs (shared LRU contention) | 1340 (944–2356) | 5 |

Runs that landed on efficiency cores (up to 2–9× slower) are left out of the
ranges.

In c2, each random-source SYN costs about 550 ns, against about 140 ns for a
SYN of a known 4-tuple. The extra ~400 ns is the insert into the full,
evicting LRU. With 3 CPUs inserting into the same map it rises to well over
1 µs per packet. This was the most expensive traffic `xdp_scrub` handles;
`-scrub-handshake-min-syns` (newer than these measurements) and
`-scrub-handshake-sample`, both off by default, avoid most of it. Spoofed-source UDP or ICMP floods
stay out of `udp_rates`/`icmp_rates`, because a source must first send a
noticeable rate.

The host table for rules, `-scrub-handshake-min-syns` and
`-fingerprint-drop-sample` came later. Measured on a 4 vCPU cloud VM (Xeon,
2.3 GHz) with `scripts/scrub_regress.sh` (IPv4), and put into the
[formula](#formula) with mlx5's `t_drv_rx` = 40 ns and `t_drv_tx` = 80 ns,
unscaled, they predict:

| Traffic, 64-byte frames | Flags | `xdp_scrub` before | after | Mpps per core before | after |
| --- | --- | --- | --- | --- | --- |
| Clean UDP, 4096 destinations with a rule each | defaults | 570 ns | 330 ns | 1.4 | 2.2 |
| Random-source SYN flood, forwarded | `-scrub-handshake-min-syns 24` | 689 ns | 415 ns | 1.2 | 1.9 |
| Flood dropped by a rule | `-fingerprint-drop-sample 16` | 171 ns | 60 ns | 4.7 | 10 |
| Clean UDP, no rules | defaults | 140 ns | 140 ns | 3.8 | 3.8 |

The SYN flood varies most between runs: another one gave 868 and 336 ns, or 1.0
and 2.2 Mpps per core.

Verifier size of `xdp_scrub` (`progstats`): 6080 translated instructions, 271k instructions
verified (6155 and 272k before the redirect change below). Instruction counts
say little about run time: almost all of the cost is in helper calls and map
lookups, not in straight-line instructions.

#### What each packet pays for

Forwarded clean UDP pays for up to 11 map lookups or updates, one `bpf_fib_lookup`,
one `bpf_ktime_get_ns` and one devmap redirect:

| Map | Type |
| --- | --- |
| `config_map` | array |
| `local_addrs` | hash |
| allowlist | LPM, skipped while empty |
| rules | array of maps + hash for single addresses, then array of maps + LPM for wider prefixes; each skipped while it has no rules |
| policy | LPM, skipped while empty |
| `blocked_ips` | hash, skipped while empty |
| `rate_gate` | array |
| `udp_rates` | shared LRU, atomic add; skipped for sources that sent little in the last second |
| fingerprint | per-CPU hash |
| `scrub_stats` | per-CPU array |
| `rule_counters` | per-CPU array, only when a rule matches |

With `-scrub-route-cache`, a per-CPU array lookup replaces `bpf_fib_lookup` for
most packets.

The rule-heavy scenario adds the walk over the rules covering the
destination: 32 rules × (8+8 port ranges + 8 source prefixes). A summary of each
rule (protocol, port span, IPv4 source span) sits next to the rule list, so
only rules whose summary matches are read in full.

The measurements above predate the `rate_gate`, summaries and skipped lookups;
the relative effect is in the [changelog](../CHANGELOG.md).

#### Scaling to a server CPU

`s` scales Apple M2 performance-core time to a 2.5–3.5 GHz server core. It is
assumed to be 1.0–1.6, and it is the largest single uncertainty in the model.
The M2 core has very high IPC and large caches, while the server core gains
from a warm DDIO LLC. Two caveats apply to the VM measurement:

- The VM's vCPUs can land on the M2's efficiency cores, so single runs
  scatter by up to ±30%.
- The VM has no NIC, so `t_bpf` there excludes the cache misses that real
  packet data and large maps cause.

### Predictions

`s` = 1.0–1.6. The ranges combine the low ends and the high ends of every
input, so they are wide on purpose: the true value should fall inside, not at
the midpoint.

| Driver family | forward | forward, 4096 rules | rule drop | random-source SYN flood |
| --- | --- | --- | --- | --- |
| NVIDIA ConnectX-4/5/6/7 (`mlx5_core`) | 2.9–5.2 | 1.4–2.6 | 5.4–11.0 | 1.0–2.0 |
| Intel E810 (`ice`), assumed like i40e | 2.6–5.3 | 1.3–2.6 | 4.4–10.0 | 1.0–2.0 |
| Intel X710/XXV710 (`i40e`) | 2.6–5.1 | 1.3–2.6 | 4.4–9.5 | 1.0–2.0 |
| Intel 82599/X5x0 (`ixgbe`) | 2.5–5.0 | 1.3–2.6 | 4.2–9.1 | 1.0–2.0 |
| Broadcom (`bnxt_en`), assumed | 2.4–4.8 | 1.3–2.5 | 4.2–9.1 | 1.0–2.0 |
| AWS ENA / gVNIC, assumed | 1.7–3.6 | 1.0–2.1 | 3.5–7.1 | 0.8–1.7 |
| virtio-net, assumed | 1.3–3.0 | 0.9–1.9 | 3.0–7.1 | 0.7–1.6 |
| veth (lab) | 1.1–2.2 | 0.8–1.6 | 2.3–4.8 | 0.7–1.3 |

All figures are Mpps per core.

Two checks support the table:

- The veth row matches the veth bench: 1.6–2.0 Mpps forward, measured on one
  CPU that also runs the sender.
- The mlx5 forward ceiling of 5.2 Mpps stays just below `xdp_fwd`'s measured
  5.3 Mpps, as it must, since `xdp_scrub` does strictly more work per packet.

The NIC dominates less than one might expect: `xdp_scrub` itself is 40–70%
of the per-packet time on a good NIC. Cheaper rules and map lookups pay off
more than a faster NIC, up to the NIC's own limits.

### Cores for line rate

Line rate (Mpps) counts 20 bytes of preamble and inter-frame gap per frame.
IMIX is 7×64, 4×594, 1×1518 (mean frame 361.8 bytes).

| Link | 64 B | IMIX |
| --- | --- | --- |
| 10 GbE | 14.88 | 3.27 |
| 25 GbE | 37.20 | 8.18 |
| 40 GbE | 59.52 | 13.09 |
| 100 GbE | 148.81 | 32.74 |

Cores needed, at the mlx5/ice-class per-core range above (best–worst case):

| Link | forward | forward, 4096 rules | rule drop | random-source SYN flood |
| --- | --- | --- | --- | --- |
| 10 GbE | 3–6 / 1–2 | 6–12 / 2–3 | 2–4 / 1 | 8–16 / 2–4 |
| 25 GbE | 8–15 / 2–4 | 15–29 / 4–7 | 4–9 / 1–2 | 19–39 / 5–9 |
| 40 GbE | 12–24 / 3–6 | 23–46 / 5–10 | 6–14 / 2–3 | 30–62 / 7–14 |
| 100 GbE | 29–59 / 7–13 | 57–114 / 13–25 | 14–34 / 3–8 | 73–154 / 17–34 |

Each cell is cores for 64 B / cores for IMIX.

These figures assume RSS spreads the flood evenly. They ignore the shared-LRU
contention that makes the SYN-flood column worse with more cores, and the
NIC/PCIe ceilings below.

### Limits outside the model

- **NIC and PCIe packet-rate ceilings.** A ConnectX-5 tops out at about
  115–126 Mpps of 64-byte drop with CQE compression [1][10]. Forwarding uses
  the PCIe link in both directions: same-NIC forwarding hit the PCIe limit at
  70 Mpps [1]. Plan 100 GbE scrub nodes for IMIX-heavy floods, or for 64-byte
  floods dropped in NIC hardware, not for 148 Mpps through XDP.
- **Multi-core scaling.** Per-CPU state (handshake LRU, counters,
  fingerprints) scales linearly. Two kinds of state are shared:
  - `udp_rates`/`icmp_rates` (per-source counters with an atomic add);
  - inserts into shared LRU maps.

  A single source spread over many queues bounces one cache line between
  cores. A random-source UDP or ICMP flood inserts into the shared LRU for
  every packet, the same cost as the random-source SYN case. In the veth lab,
  3 CPUs in that mix ran 40% slower than without the inserts
  ([scrub-throughput.md](scrub-throughput.md)).
- **RX ring size.** On mlx5, 6-core redirect rose from 29.8 to 46.1 Mpps when
  RX rings shrank from 1024 to 256 descriptors, because the working set fit
  DDIO [2]. Larger rings absorb bursts but cost peak rate.
- **Kernel version.** mlx5 single-core drop moved between 20 and 32 Mpps
  across 5.15–6.16 [5][6]. Re-measure after kernel upgrades.

## Tuning guide

In order of impact:

1. **Native XDP on both ports.** The collector refuses generic XDP unless you
   pass `-allow-generic`, and logs each port's mode and driver features at
   start-up ("Scrub port attached"). With `-allow-generic`, if the inside
   port falls back to generic, the outside port is attached in generic mode
   too, because a native redirect into a port without native XDP is dropped.
   Check the mode with `ip link show <port>`: `xdp` means native and
   `xdpgeneric` means generic.
2. **Turn off LRO and HW-GRO.** Run `ethtool -K <port> lro off rx-gro-hw off`;
   native XDP refuses to attach otherwise.
3. **Keep the MTU at or below the single-buffer limit** (table above).
4. **Spread RX over cores:**
   - Run `ethtool -L <outside> combined <n>`, with n = the cores you give to
     scrubbing, all on the NIC's NUMA node.
   - Check `ethtool -x <outside>` for an even indirection table.
   - Keep `rxhash` on.

   Spoofed floods spread well across queues. A single-source flood lands on
   one queue, but it is also the case the per-source limits drop cheaply.
5. **Pin IRQs:**
   - Stop `irqbalance`, or ban the NIC's IRQs from it.
   - Set `/proc/irq/<n>/smp_affinity_list` one-to-one from queues to cores on
     the NIC's NUMA node.
   - Keep the collector process, the analyzer and everything else off those
     cores.

   `yeetctl nic-check` warns about IRQs on remote-NUMA CPUs.
6. **RX ring size.** 512–1024 descriptors is a good start (`ethtool -G <port> rx 1024`):
   - Raise it if `rx_missed`/`rx_out_of_buffer`-style counters grow in short
     bursts while the cores are not saturated.
   - Lower it (256–512) if the cores are saturated and the LLC miss rate is
     high.
7. **NAPI.** Defaults are right for XDP: interrupt mitigation plus NAPI
   polling already batches up to 64 packets per poll.
   - Busy polling (`net.core.busy_poll`, `SO_PREFER_BUSY_POLL`) applies to
     sockets and AF_XDP, not to `xdp_scrub`.
   - Threaded NAPI (`echo 1 > /sys/class/net/<port>/threaded`) lets the
     scheduler move RX processing, which only helps when the cores also run
     other work.
   - Leave `napi_defer_hard_irqs`/`gro_flush_timeout` at 0 unless you measure
     a gain.
8. **mlx5 specifics:**
   - Keep `rx_striding_rq` on (the default on most NICs).
   - Enable `rx_cqe_compress` on PCIe-bound 100 GbE setups
     (`ethtool --set-priv-flags <port> rx_cqe_compress on`). It was needed for
     the 115 Mpps result [1].
   - ntuple filters are unavailable in switchdev mode.
9. **Routes.** Keep the FIB on the scrub node small (default route plus the
   inside prefixes). `bpf_fib_lookup` against a full table costs about
   100 ns per packet [2].
10. **CPU mitigations and frequency.** Retpoline and KPTI cost indirect calls
    in the driver path. Fix the CPU frequency governor to `performance`, since
    floods arrive suddenly.

## NICs to buy or test first

1. **NVIDIA ConnectX-6 Dx or ConnectX-7 (`mlx5_core`), 25/100 GbE.**
   - The most measured XDP driver, with every feature (redirect target, multi-buffer, AF_XDP
     zero-copy, all RX metadata kfuncs).
   - tc flower hardware drop with counts per filter, which `-scrub-hw-predrop` needs.
   - The first hardware entry for [scrub-throughput.md](scrub-throughput.md).
2. **Intel E810 (`ice`), 25/100 GbE.** Full XDP feature set and Flow Director
   with up to 16k ntuple drop filters, but no published XDP rates. Measuring it
   closes the model's biggest gap. Its filters report no drop counts, so
   `-scrub-hw-predrop` does not support it.
3. **Intel X710/XXV710 (`i40e`), 10/25 GbE** for small sites: mature XDP, but
   no RX metadata and older silicon.
4. **Broadcom (`bnxt_en`)** only if already deployed: XDP works, but there are
   no published rates and tc offload depends on firmware.

Cloud and virtual NICs (`ena`, `gve`, `mana`, `virtio_net`) work but are bound
by the provider's PPS allowance. They suit labs and small deployments, not
volumetric scrubbing. The lab host (`lab`, Realtek RTL8111 on `r8169`, one
queue, 1 GbE) has no native XDP and can only run scrub mode with
`-allow-generic`.

## yeetctl nic-check

```bash
sudo yeetctl nic-check -role outside eth0
sudo yeetctl nic-check -role inside eth1
```

Runs locally, without the collector, and only reads state:

- **Driver identity:** driver, firmware and bus (ethtool ioctl).
- **XDP:** the attached program and its mode (netlink), and the driver's XDP
  and RX metadata features (netdev netlink, 6.3+).
- **Queues and IRQs:** queues against CPUs on the NIC's NUMA node, and IRQ
  affinity.
- **ethtool settings:** `irqbalance`, ring sizes, channels and offloads
  (`ethtool -g/-l/-k`, when ethtool is installed).
- **Model output:** the per-core prediction for the driver, plus the cores
  needed for 64-byte and IMIX line rate at the link speed.

It warns about:

- generic mode;
- missing redirect or xmit support for the given role;
- LRO/HW-GRO on;
- an MTU above the single-buffer limit;
- a single RX queue;
- remote-NUMA IRQs.

## What packetyeeter uses from the drivers

- **Devmap redirect with bulking.**
  - `xdp_scrub` redirects through a `DEVMAP_HASH` (`tx_ports`), so frames are
    queued per CPU and handed to the inside driver's `ndo_xdp_xmit` 16 at a
    time, at the end of each NAPI poll.
  - The map-less `bpf_redirect(ifindex)` is bulked too since 5.6, but adds a
    device lookup per packet.
  - `xdp_scrub` calls `bpf_redirect_map` once per packet, with `XDP_PASS` as
    the miss action. That call doubles as the check that the FIB's egress
    port is a scrub port, before the frame is rewritten.

    Before, a separate lookup did that check, so this saves one devmap hash
    lookup per forwarded packet (an estimated 5–10 ns). The VM measurements
    could not resolve the difference from noise.
- **Driver feature checks.** At start-up the collector logs each scrub port's
  attach mode and its `xdp-features`/RX metadata features. It warns when:
  - the outside driver lacks `XDP_REDIRECT`;
  - the inside driver lacks `ndo_xdp_xmit`, in which case the kernel drops
    every redirected frame (`-EOPNOTSUPP` in `__xdp_enqueue`) while
    `xdp_scrub` still counts it as forwarded.
- **RX metadata kfuncs are not used, on purpose.**
  - `bpf_xdp_metadata_rx_hash` would give the NIC's RSS hash for free, but
    `xdp_scrub` computes no hash of its own: map hashing happens inside the
    kernel's map code and cannot take a precomputed hash.
  - An RSS hash cannot replace an exact map key without false matches between
    sources.
  - Programs that call these kfuncs must be loaded bound to one device
    (`BPF_F_XDP_DEV_BOUND_ONLY`), which `xdp_scrub` would need per outside
    port.
  - The kfuncs need 6.3+ (VLAN 6.8+), and i40e, ixgbe, ena and sfc implement
    none.

  The VLAN-tag kfunc could later let tagged outside ports stay on the fast
  path. That is a feature change, not an optimisation.
- **Multi-buffer and AF_XDP zero-copy are not used.** Scrub ports run at
  standard MTUs, and the data path never leaves the kernel.

## Design: NIC hardware pre-drop of FlowSpec-like rules

Built as `-scrub-hw-predrop`, off by default. How to run it is in
[operations.md](operations.md#drops-in-the-network-card); this section says why it
works the way it does.

Many small packets fill the cores before they fill the port, and no XDP program
can change that: receiving the packet is most of the work. A filter in the card
drops before the packet costs PCIe bandwidth, a descriptor or CPU time.

The card must not drop a packet that `xdp_scrub` would have let through. The other
way round is harmless, because XDP keeps every rule. What the card may read
differently therefore stays in XDP, apart from [broken packets](#broken-packets).

### Which mechanism, which cards

Filters are tc flower filters with `skip_sw`, and only on `mlx5_core`. A driver
qualifies only if it reports how many packets each filter dropped: without that,
the end of an attack and a working filter look the same. Read from the Linux 7.0
driver sources:

| Mechanism | Drops in the card | Counts per filter |
| --- | --- | --- |
| tc flower on `mlx5_core` | yes | yes, refreshed once a second |
| tc flower on `ice` (E810) | yes | **no** (no `FLOW_CLS_STATS`) |
| tc flower on `bnxt_en`, `sfc` | depends on firmware or card generation | yes, not tested |
| tc flower on `i40e` | cloud filters only | no |
| ethtool ntuple, any driver | yes | **no** (the interface has no field for them) |

`mlx5_core` needs a kernel with `CONFIG_MLX5_CLS_ACT`, which not every distribution
sets; see [operations](operations.md#drops-in-the-network-card).

### Which rules

A rule can go into the card if all of this holds:

- Its action is `DROP`.
- The card can match it exactly. Not in the card are rules with `pkt_len`, IPv6
  rules with `fragment`, and IPv6 rules for protocols other than TCP, UDP and
  ICMPv6. A card may read the number of an extension header where XDP reads the
  protocol behind it.
- It needs at most 64 filters. `mlx5` matches no port ranges, so a range is split
  into blocks that a mask can express, for example 1024-65535 into 6. Several
  protocols, sources and ranges multiply.
- No rule that is evaluated before it can match the same packet. The card knows no
  order, and the earlier rule may let the packet pass or has to count it.
- Its destination contains no address of the node and no multicast or link-local
  address, which XDP exempts from rules.

Filters with ports or TCP flags never match fragments; XDP drops those.

`mlx5_core` makes every filter match only frames without a VLAN tag, so XDP has to drop
tagged ones. That is how the driver's source reads, and a real ConnectX-5 did the same
with 802.1Q and 802.1ad tags. A card that looked behind the tag would do no harm,
because XDP applies the same rules there.

The card gets at most 1024 filters, and at most 64 a second, since rule changes wait
meanwhile. By default every rule that fits goes in at once, by `priority`, so that the
card drops from the start of a flood. With `-scrub-hw-predrop-min-pps`, a rule only
moves in once it drops that much, busiest first, and moves back after a minute below
half of that. Until then, XDP records who sends the packets, which the card cannot.

#### Broken packets

XDP and the card may disagree about packets whose headers do not add up. The card can
then drop some that XDP lets through, always to a destination that a `DROP` rule in the
card covers:

- IPv6 packets whose headers XDP cannot follow (more than 8 extension headers, two
  Fragment headers, a chain that is cut off, or a first fragment that ends within its
  TCP or UDP header). XDP drops them, except from sources with a `monitor` policy.
- Unfragmented packets that end within their TCP or UDP header. XDP finds no ports or
  flags in them and forwards them. No receiver accepts them.
- IPv6 packets with an authentication header (AH) in front of TCP or UDP, if a card
  looks behind it. XDP does not. This has to be checked on real cards.

### Rule changes

A rule change removes filters that no longer fit **before** XDP gets the new rules,
so a new `PASS` rule is not overruled by the card. If the change then fails, XDP
drops for these rules. If XDP's previous rules cannot be restored either, no rule
goes into the card until a change succeeds. Filters are only added once a second,
after XDP has the rule.

If the card does not let go of a filter, a change that lets packets through which the
filter goes on dropping and XDP drops so far is refused as a whole, and XDP keeps the
previous rules. So XDP and the card agree, and whoever sent the change is told. This
goes by what the filter matches, whether its rule is still there, has expired, or is
from an earlier run. The collector does not know what filters of an earlier run match,
so as long as one is left, or the filters cannot be listed after the start, every change
counts that lets through what XDP drops. The same goes for more than 64 different
filters, as comparing each takes too long. Some changes are refused needlessly, for
example if several rules together replace one, if only the rate of a `RATE_LIMIT` rule
changes, or if a rule goes that had no effect behind a `PASS` rule. The removal is tried again every second,
and no further rule goes into the card until it works. A change is not refused:

- From **30 seconds after the first refusal** on, until a change finds no filter stuck.
  An analyzer sends all its rules in one change, every minute, so a faulty card would
  otherwise keep every new rule out, and rules would expire because their renewal is
  refused. The filter then overrules XDP until it is gone, which is logged.
- If it only adds rules that drop or count, or only lets through what the filter does not match.
- If XDP lets the packets through already. The card then drops them either way, and the
  other rules in the change are needed. So the first rules after a start always go in.
- When rules expire. Keeping them would only drop more.

All filters share one priority (1) and one chain (0): cards that cannot chain flow
tables accept no other. A priority holds filters of one protocol, so IPv4 and IPv6
filters are all of protocol `all`, with the EtherType as a match. Each filter
carries a cookie, and the collector only ever removes filters with it. If priority 1
is used by someone else, the feature stays off.

`mlx5` creates its table for tc filters with the first filter and deletes it with the
last one. Both times the card switches to another root table, through which all received
packets go. To keep that out of a flood, one filter stays in from start to stop, except
after the card was given up: for 30 seconds, or until no stuck filter is left (see below).
It matches no packet that should ever arrive (destination `0.0.0.0` and protocol 253, for
experiments), and it lets through what it matches. It has the same fields as a rule for
an address and a protocol, because `mlx5` searches filters with the same fields together,
but only for the first four combinations. Counted with the 7.0 driver, a rule that comes
or goes then costs three firmware commands, instead of seven each for the first and the
last. An idle card is only looked at in the driver's
memory. The price is that packets pass the table also while no rule is in the card, and
that the driver asks for its counters every second.

### Counting

The card's counts are read once a second and added to the counts that XDP keeps,
so that everything built on them goes on working. The part that the card dropped is
also reported on its own; see
[operations.md](operations.md#drops-in-the-network-card).

- `mlx5` asks the card every 1.02 s, and the collector asks the driver every second.
  Just adding that up makes the age of the counts vary by 2 s, so a rate over 10 s can
  be 8% too low. The driver also says when it took the counts, to 10 ms. So each
  increase is spread evenly over the time it was counted in, and read 2.5 s back, where
  nothing is missing any more. Counts are then always equally old, and never more than
  what the card reported.
- What a filter drops in its last second is lost.
- The card counts frames. For counts of IP bytes, 14 bytes of Ethernet header per
  packet are taken off.
- A rule's counts go on when it moves between the card and XDP.

### Failures

| What happens | Result |
| --- | --- |
| Card, driver or `hw-tc-offload` missing, or the card does not count | noticed at start; XDP drops, tried again every 30 seconds |
| The idle card loses its filters, for example in a reset | noticed within about 30 seconds or before the next rule goes in, by the filter that stays in; the card is then opened again at once |
| The card refuses a rule, or has no room | XDP drops; tried again after 30 seconds. `packetyeeter_scrub_hw_up` stays 1, see `packetyeeter_scrub_hw_skipped_rules` |
| Device reset, filters gone or no longer counted | noticed at the next read; the card is opened again after 30 seconds, and the rules move back in. If the interface itself was replaced, as by `devlink dev reload`, XDP is gone from it too, and the collector has to be restarted |
| Counters or filters unreadable three times in a row | all rules leave the card for 30 seconds |
| Filter cannot be removed | it goes on dropping; logged, `packetyeeter_scrub_hw_stuck_filters` is above 0, tried again every second, and if the card was given up, after 1, 2, 4 seconds and so on up to 30. Changes that it would overrule are refused at first, and no further rule goes into the card |
| Card or driver hangs | a rule change that takes a filter out waits for it, and so does a stop, but not for each filter: after one that failed and took over a second, a rule change leaves the others for later, and a stop tries once more; other changes, and the end of rules that expire, only wait while the collector reads or moves filters or opens the card again |
| Collector stops | filters are removed first |
| Collector is killed, or a stop takes over 5 seconds | **filters stay and go on dropping**, unlike XDP; the next start removes them before anything else, in every mode and with or without the flag |

### What was tested

- The translation against a model of XDP's matching, with random rules and packets
  (`go test ./pkg/collector/hwdrop`).
- The filters in a Linux 7.0 kernel, matching in software on a veth pair, and with
  the real `mlx5_core` driver on an emulated ConnectX card
  (`make e2e-hwdrop-test`). The emulated card matches and counts, but it says
  nothing about speed, table sizes or what real firmware does.
- On a real ConnectX-5 (2x25G, kernel 7.3.8 with `CONFIG_MLX5_CLS_ACT`), with UDP packets
  of 64 bytes at 37 Mpps, 7 of 8 of them matched by three `DROP` rules. Over about 10 seconds
  of each 22-second flood, clean traffic lost 0.00 and 0.01% with the flag, and 16.2
  and 16.7% without it. With the flag the cores were 8 to 17% busy, without it 100%.
- The counts on the same card, in six floods of that kind over 55 seconds: the drop
  metric matched the port counters to the packet, about 1.78 billion drops each. In
  windows of 10 seconds it was between 0.11% too low and 0.004% too high. The `clsact`
  qdisc was gone after each of six normal stops.
- One IPv6 and one IPv4 rule together on that card, at 10 Gbit/s of mixed sizes: it
  dropped what both matched.
- Frames with a VLAN tag on that card (firmware 16.35.1012), 1,000 of each kind to an
  address with a `DROP` rule, sent once: the card dropped all without a tag, and none with an
  802.1Q or 802.1ad tag. XDP dropped those, all 1,000 of each.
- The filter that stays in, on that card: 20 cycles in which rules went in and out and then
  stayed out, in a flood of 10.9 Mpps. Without it, the card's root table changed 240
  times. With it, only once at the start and once at the stop.
- **Not on a real card:** longer runs, many filters, IPv6 floods at line rate, TCP or
  fragmented floods, how long filters take to go in, a rule that leaves the card during
  a flood, and a killed collector.

## Sources

Tags: [I] independent measurement, [V] vendor (the NIC maker on its own
driver), [K] kernel source or docs.

1. [I] Høiland-Jørgensen et al., "The eXpress Data Path", CoNEXT 2018.
   ConnectX-5, Xeon E5-1650 v4: 24 Mpps/core drop, 115 Mpps max, PCIe limit
   70 Mpps for same-NIC forwarding.
   <https://github.com/xdp-project/xdp-paper/blob/master/xdp-paper.tex>
2. [I] xdp-paper benchmark data:
   - bench05, `XDP_REDIRECT` via devmap: 8.65 Mpps/core; 6 cores 29.8 → 46.1 Mpps with 1024 → 256 RX ring.
   - bench04, `xdp_fwd`: 5.2–5.4 Mpps/core, 3.45 with a full BGP table.

   <https://github.com/xdp-project/xdp-paper/blob/master/benchmarks/bench05_xdp_redirect.org>,
   <https://github.com/xdp-project/xdp-paper/blob/master/benchmarks/bench04_fwd.org>
3. [I/K] Merge ba92660362ec (Linux 5.6): devmap redirect 8.4 Mpps on 1 CPU,
   bulking for `bpf_redirect(ifindex)`.
   <https://github.com/torvalds/linux/commit/ba92660362ec>
4. [V] mlx5 commit 58b99ee3e3eb (Linux 4.19): redirect_map 7 Mpps on one
   queue at 2.5 GHz. <https://github.com/torvalds/linux/commit/58b99ee3e3eb>
5. [V] mlx5 commit b66b76a82c88 (Linux 6.16): ConnectX-6 Dx `XDP_DROP` 31.5–32.3 Mpps, 1 channel.
   <https://github.com/torvalds/linux/commit/b66b76a82c88>
6. [I] S. Miano, netdev regression report, June 2024: ConnectX-6 Dx `XDP_DROP` 30 Mpps (5.15) vs
   20–22 Mpps (6.2–6.10). Quoted from search snippets; the archive was
   unreachable. <https://lore.kernel.ime.usp.br/netdev/87wmmkn3mq.fsf@toke.dk/>
7. [I] Cloudflare, "How to drop 10 million packets per second": 10.1 Mpps
   `XDP_DROP` per core on 10 GbE Intel, 4.14 with KPTI/retpoline.
   <https://blog.cloudflare.com/how-to-drop-10-million-packets/>
8. [I] Brouer, commit 735fc4054b3a (Linux 4.18): bulked `ndo_xdp_xmit`,
   ixgbe 6.85 and i40e 6.72 Mpps redirect.
   <https://github.com/torvalds/linux/commit/735fc4054b3a>
9. [I] Brouer, generic vs native XDP on mlx5: 8.15 vs 19.8 Mpps drop.
   <https://prototype-kernel.readthedocs.io/en/latest/blogposts/xdp25_eval_generic_xdp_tx.html>
10. [V] mlx5 commit 22f453988194 (Linux 4.17): striding RQ `XDP_DROP`
    126 Mpps at 64 bytes, 24 rings. <https://github.com/torvalds/linux/commit/22f453988194>
11. [K] XDP RX metadata kfuncs and netdev netlink spec.
    <https://docs.kernel.org/networking/xdp-rx-metadata.html>,
    <https://docs.kernel.org/netlink/specs/netdev.html>
12. [K] NAPI, busy polling and threaded NAPI.
    <https://docs.kernel.org/networking/napi.html>
13. [K] Intel driver documentation (XDP frame size, Flow Director caveats).
    <https://docs.kernel.org/networking/device_drivers/ethernet/intel/ice.html>,
    <https://docs.kernel.org/networking/device_drivers/ethernet/intel/i40e.html>,
    <https://docs.kernel.org/networking/device_drivers/ethernet/intel/ixgbe.html>
14. [I] Brouer, "XDP – DDoS protecting", LLC 2017.
    <https://people.netfilter.org/hawk/presentations/LLC2017/XDP_DDoS_protecting_LLC2017.pdf>
15. [K] Driver capability matrix: `xdp_features` and `xdp_metadata_ops` in
    each driver under <https://github.com/torvalds/linux/tree/master/drivers/net>,
    and `__xdp_enqueue` in <https://github.com/torvalds/linux/blob/master/kernel/bpf/devmap.c>.
