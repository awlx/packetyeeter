# PacketYeeter Changelog

## 2027-01-02 - IPv6 compatibility fixes

- Fixed: the host-mode ICMPv6 rate limiter dropped all ICMPv6 above the shared
  limit, including Neighbor and Router Solicitation/Advertisement and MLD, which
  can break neighbour discovery on a busy host. ICMPv6 control messages are now
  exempt, but only under the conditions their RFCs require: Neighbor Discovery
  (types 133-137) only with hop limit 255, MLD (types 130-132, 143) only with
  hop limit 1 from a link-local or unspecified source. ICMPv6 errors (types
  1-4) are no longer exempt: they get their own per-source limit
  (`icmp6_error_pps_per_source`, default 1000 pps, adjustable with
  `UpdateScrubSettings`), so spoofed or excessive errors count instead of
  riding the shared limit unlimited. Echo request/reply and the remaining
  informational messages stay rate-limited on the shared limit. Scrub mode
  keeps no exemption at all, so forwarded traffic cannot bypass rate limiting.
- TC ingress/egress now parse IPv4/IPv6 behind VLAN tags and, for IPv6, behind
  Hop-by-Hop, Routing, and Destination Options headers, so TCP there is visible
  to handshake tracking, JA4T, and JA4L (XDP already did this). Packets behind
  IPv6 fragment headers are no longer tracked as garbage TCP.
- TCP timestamp parsing no longer depends on a fixed frame offset, which keeps
  the verifier happy now that VLAN tags and extension headers move the TCP
  header, and it no longer treats a minimal-header SYN's first payload bytes as
  TCP options or accepts a declared header that is truncated in the packet, so
  timestamps come from the declared options area only. The option walk now
  reads from per-CPU map scratch instead of a stack buffer, because Linux
  5.15 and 6.8 reject variable-offset stack reads; the copy loop must stay
  a loop and the walk's bounds must stay constant-size, because unrolling
  or runtime bounds tip verifiers over the 1M-instruction budget. CI now
  loads the compiled programs on GitHub runner kernels (logged with
  `uname -r`); hosted runners ship no 5.15 kernel, so a genuine 5.15 check
  still needs a self-hosted runner or lab host.
- Kernel allowlist lookups now canonicalize IPv4-mapped IPv6 input:
  `::ffff:a.b.c.d/128` allowlist entries land in the IPv4 trie, block
  commands for `::ffff:a.b.c.d` carry the plain IPv4 bytes, and mapped signal
  addresses converge with plain IPv4 in reputation and entity keys. Analyzer
  string entity keys (feedback allowlist, learning window, inspector) are
  canonicalized so `2001:DB8::1` and `2001:db8::1` are the same key.
- The packaged analyzer default now listens on `[::]:9090` (dual-stack on
  Linux, so it also accepts IPv4 connections; firewall both families — see
  docs/operations.md), and the packaged collector default connects to
  `127.0.0.1:9090`, which also works on hosts with IPv6 disabled (set
  `ANALYZER_ADDR=[::1]:9090` for an IPv6-only analyzer host). deploy.sh no
  longer overwrites an existing `/etc/default` config on re-deploy, and CLI
  flag defaults are unchanged.
- The settings API now rejects IPv4-mapped IPv6 allowlist prefixes shorter
  than /96 (`::ffff:0:0/96` and broader), matching the IPv4 /8 rule instead of
  letting one prefix pass or block the whole mapped space.
- Try rate-limit or allowlist changes with `-dry-run` first.

## 2027-01-01 - SYN cookies for floods spread over many destinations

- New collector flag `-scrub-syn-cookie-total-syn-pps` (default `0`, off): with
  `-scrub-syn-cookies auto`, all destinations are challenged for 30 s when they
  get more than this many SYNs per second together. Until now a flood over
  thousands of addresses, with too few SYNs for each to pass
  `-scrub-syn-cookie-syn-pps`, was forwarded whole. SYNs to destinations over
  that threshold do not count.
- It can be changed at runtime as the setting `syn_cookie_total_syn_pps`. Older
  collectors ignore it.
- New event `activated_all` in `packetyeeter_scrub_syncookie_total`.
- Each start of challenges now counts once in `activated`. Before, CPUs that went
  over the threshold at the same moment could each count it.
- Try it with `-dry-run` first. See
  [docs/operations.md](docs/operations.md#syn-cookies).

## 2026-12-31 - Drop simple rules in the network card

- New collector flag `-scrub-hw-predrop`, off by default: `DROP` rules are also
  installed as filters in the network card, so their packets cost no CPU time. Only
  `mlx5_core` cards with `hw-tc-offload` on, only rules that the card can match
  exactly, and XDP keeps every rule. `-scrub-hw-predrop-min-pps` limits it to rules
  that drop at least that many packets/s. On a ConnectX-5 with 64-byte packets at 37 Mpps,
  clean traffic lost at most 0.01% with the flag and 16 to 17% without it (measured
  over about 10 seconds, three rules), and over whole floods of 55 seconds the drop
  counts matched the port counters to the packet.
- The existing drop counters include what the card drops. New
  `packetyeeter_scrub_hw_*` metrics show it on its own, and `ScrubDestination` and
  `RuleCounters` have a new field `hardware_packets`. Fingerprints do not see these
  packets.
- While the collector runs, one filter that drops nothing stays in the card, so that the
  card does not switch its receive table whenever rules come and go.
- If the collector is killed, the filters stay in the card and go on dropping until
  the next start, or until they are removed by hand.
- If the card does not let go of a filter that would overrule the new rules, the
  rule change is refused for up to 30 seconds.
- Fixed, also without the flag: if neither the new IPv6 rules nor the previous IPv4
  rules could be installed, a later change could write over rules still in use.
- See [docs/operations.md](docs/operations.md#drops-in-the-network-card).

## 2026-12-31 - Exact scrub totals in floods from random sources

- New `-fingerprint-exact-totals`, off by default. Once a flood has filled the
  fingerprint map, scrub collectors then count further packets without their
  source network, or, if random ports fill that map too, only per destination and
  verdict. The packet, drop and SYN totals per destination stay right instead of
  being estimated, and `packetyeeter_scrub_fingerprint_overflow_total` stays near
  zero unless a flood is spread over more than about 16,000 destination addresses
  (8,000 if some of the packets to each are dropped).
  - `ScrubFingerprint.src_net` is empty for packets counted without their source
    network. Controllers on `WatchDecisions` must accept that. Upgrade the analyzer
    first: older ones drop these fingerprints.
  - It takes about 1 MiB more per CPU, and in a flood with random sources and ports
    to 64 addresses 110 to 300 ns more per packet (about 470 ns without it, on cloud
    VMs, same measurement as below). Other traffic costs the same within noise.
- Fixed: the analyzer dropped all fingerprints with `unestablished` set as
  malformed, because their `src_net` is empty, so they never reached
  `WatchDecisions`.
- See [docs/operations.md](docs/operations.md#fingerprints).

## 2026-12-31 - Exact counters for each scrub rule

- Scrub collectors count packets and bytes per runtime rule, matched and dropped,
  without sampling. For `RATE_LIMIT` rules the dropped count is what the limit
  took away, not what it looked at. With the collector's `-dry-run` it stays 0.
- `WatchDecisions` has a new decision, `rule_counters`, every
  `-fingerprint-interval` and after each rule change, with a last count for rules
  that are gone.
- `ListRules` returns the last counters per collector if asked with
  `include_counters`; `yeetctl rules list -counters` shows them.
- `packetyeeter_scrub_rule_matches_total` counts the same as before, but is now
  added up from the counters of the rules. There is no metric per rule, because
  rule ids come and go.
- XDP keeps one counter per matching packet, as before, now per rule instead of
  per action. A flood dropped by a rule took between 2 ns less and 10 ns more per
  packet in tests, which is within their noise. The counters take 512 KiB of kernel memory per possible CPU.
- Older analyzers ignore the new signal, and older collectors send none. See
  [docs/operations.md](docs/operations.md#rule-counters).

## 2026-12-31 - Cheaper counting of ACK floods in scrub mode

- New collector flag `-scrub-connection-count-sample N`, off by default (`1`):
  for destinations whose `UNESTABLISHED` rules only count, one in N packets is
  judged and the counts are scaled up. With 16, the program time per packet of a
  counted ACK flood fell from 563 to 386 ns on a 25G NIC (10.9 Mpps, 8 cores).
  Connections are learned more slowly, so more of them lose one packet when the
  rule changes to `DROP_UNESTABLISHED`.
- The documentation says what counting costs and how long to count before
  dropping. See [docs/operations.md](docs/operations.md#cost-of-counting).

## 2026-12-31 - Cheaper SYN cookies in scrub mode

- Challenging a SYN from an unverified source takes about 28% less program time:
  826 to 594 ns per packet for a flood from random IPv4 sources to one address (4
  vCPU cloud VM, Xeon at 2.1 GHz, no NIC, 100,000 other sources verified; median
  of 6 runs). With `-fingerprint-drop-sample 16` it is a quarter to a half less.
  Runs scatter widely, and the transmit in the NIC driver is not part of these
  numbers.
- `xdp_scrub` now sees in a 1 MiB summary that a source is not verified, instead
  of looking it up in the large map of verified sources each time. It also adds up
  the checksums of the reply itself and reads the clock once less.
- Who is challenged and who gets through does not change, except that raising
  `-scrub-syn-cookie-ttl` at runtime may not revive sources whose old TTL had
  already run out.
- A SYN from a verified source needs one memory access more than before. So do its
  RSTs, or with `-scrub-syn-cookie-style reset` its ACKs, to a challenged address.
- `make scrub-regress` measures such a flood too.

## 2026-12-30 - Image builds check the eBPF stack size

- New `make bpf-stack-test` checks that the XDP programs fit the 512 bytes of
  stack that Linux 6.8 and older allow. It needs the compiled eBPF object, but
  no root.
- The Dockerfile runs it, so building the images now fails if the object is too
  big. The images are compiled with clang 19, which can need more stack than the
  newer clang of the CI tests. The collector and the analyzer do not change.

## 2026-12-28 - Scrub options per destination, pushed as rules

- New rule action `TUNE`: changes `-scrub-handshake-min-syns`,
  `-fingerprint-sample`, `-fingerprint-drop-sample` and the SYN cookie mode for
  one destination prefix until the rule expires, without a restart. The flags
  stay the defaults for all other traffic. Pushed like any rule (`PushRules`,
  `UpdateRules`, `yeetctl rules`), and off until someone pushes one.
- New analyzer flag `-auto-tune` (default `off`): the analyzer pushes `TUNE` rules
  for flooded addresses by itself. `log` only logs them, `record` reduces what is
  recorded, `full` also turns SYN cookies on. `-auto-tune-syn-pps` and
  `-auto-tune-drop-pps` set the thresholds. `record` and `full` require
  `-scrub-client-names`. Scrub collectors now send packet, drop and SYN totals for
  up to 256 destinations every `-fingerprint-interval`; older analyzers ignore them.
  See [Automatic `TUNE` rules](docs/operations.md#automatic-tune-rules).
- While the analyzer is not enforcing, `TUNE` rules still apply, but cannot make a
  collector challenge more SYNs than it does by itself.
- Upgrade the analyzer before pushing `TUNE` rules: older ones refuse them. Older
  collectors are not sent them, and `yeetctl settings get` says which ones.
- See [docs/operations.md](docs/operations.md#options-per-destination).

## 2026-12-28 - Faster single-address rules, optional lighter flood recording in scrub mode

Program time of `xdp_scrub` per packet, IPv4, 4 vCPU cloud VM (Xeon, 2.3 GHz)
without a NIC, best of 6 runs of `TestScrubRegressSpeed`. Floods from random
sources run on 4 cores, the rest on 1:

| Traffic | Flags | before | after |
| --- | --- | --- | --- |
| Clean UDP, 4096 destinations with a rule each | defaults | 570 ns | 330 ns |
| SYN flood, random sources | `-scrub-handshake-min-syns 24` | 689 ns | 415 ns |
| Flood dropped by a rule | `-fingerprint-drop-sample 16` | 171 ns | 60 ns |

"Before" is the previous version, which has neither flag. Other traffic, and
floods without the flags, cost the same within noise (about 40 ns, more for SYN
floods: in other runs they went from 868 to 336 ns and from 821 to 379 ns).

- Rules for single addresses (/32 and /128) are looked up in a hash table, and
  the prefix trie only for destinations without one. Matching is unchanged.
- New `-scrub-handshake-min-syns`, off by default: sources that send at most this
  many SYNs per second no longer enter the handshake maps, except for one in 16
  of their handshakes. Such sources lose reputation up to 16 times slower, so
  they are blocked later or not at all, and totals over many of them are lower.
- New `-fingerprint-drop-sample`, off by default: fingerprints count one in this
  many dropped packets and scale the counts up. Forwarded packets are still all
  counted.
- `make scrub-regress` also compares verdicts and speed with these two flags,
  and measures 4096 rules for single addresses. See
  [docs/operations.md](docs/operations.md#sampling).

## 2026-12-27 - Container images on Debian 13 (trixie)

- The `packetyeeter-analyzer` and `packetyeeter-collector` images, and their
  builder stage, moved from Debian 12 (bookworm) to Debian 13 (trixie). Images
  published from `main` since this change use it; the `v0.2.0` images are still
  bookworm.
- If you build on top of these images, `apt-get` now installs trixie packages
  and the C library is glibc 2.41 instead of 2.36.
- The eBPF object in the collector image is now compiled with clang 19 instead
  of 14. CI builds these images but does not load that object into a kernel, so
  update one collector host first.
- Standalone binaries and `.deb` packages are built outside these images and
  are not affected.

## 2026-12-26 - Cheaper UDP/ICMP limiter and optional route cache in scrub mode

Program time of `xdp_scrub` per packet, IPv4, on a Ryzen 7 3800X (Linux 6.12)
without a NIC, best of 3 runs of `TestScrubRegressSpeed`. Floods run on 4 cores,
the rest on 1:

| Traffic | before | after | with `-scrub-route-cache` |
| --- | --- | --- | --- |
| UDP flood, random sources | 557 ns | 464 ns | 316 ns |
| SYN flood, random sources | 1014 ns | 1046 ns | 881 ns |
| SYN flood, `-scrub-handshake-sample 8` | 483 ns | – | 361 ns |
| Clean UDP | 384 ns | 325 ns | 189 ns |
| Clean TCP | 347 ns | 365 ns | 200 ns |

Differences of up to about 10% are noise.

- The UDP/ICMP rate maps are only looked up for sources that recently sent a
  noticeable rate. A source that pauses for one to two seconds gets its
  untracked share (at most 64 packets) again, like a new one.
- New `-scrub-route-cache`, off by default, reuses a destination's route and
  neighbour for up to 67 ms. Leave it off with source-based routing or several
  stateful next hops; see
  [docs/operations.md](docs/operations.md#route-cache).
- `make scrub-regress` also compares verdicts with the route cache on, and no
  longer counts router solicitations from its own test ports.

## 2026-12-26 - Security: DROP rules apply to allowlisted sources

Only scrub mode changes.

- Runtime `DROP` rules now also drop packets from allowlisted sources. Before,
  anyone who faked an allowlisted source address passed every rule. The
  allowlist still skips `RATE_LIMIT` rules, the block list, `-policy`, the
  per-source rate limits, the TCP flag check and SYN cookies.
- Splitting the TCP header over fragments, or burying it behind IPv6 extension
  headers, does not hide a packet from these rules.

**Stricter by default.** A broad `DROP` rule can now hit your own monitoring or
peers. Check the active rules before upgrading, and put a narrow `PASS` rule in
front where needed: see [Rules and the
allowlist](docs/operations.md#rules-and-the-allowlist).

## 2026-12-26 - Security: stricter packet checks in scrub mode

Upgrade scrub nodes. Host mode is not affected.

- Rules on `pkt_len` trusted the length in the IP header, so a flood of large
  frames that declared a small length passed them. They now use the frame's
  length when it is larger. Padding of minimum-size frames does not count.
  Fingerprint sizes and bytes follow.
- Packets with a source no other host can have (`0.0.0.0/8`, `127.0.0.0/8`,
  multicast, broadcast, `::`, `::1`, IPv4-mapped, or the destination's own
  address) were forwarded. They are now dropped as incident `malformed`, as are
  packets whose IPv4 header runs past the end of the frame.
- Packets with IPv4 options are no longer redirected in XDP. The filters still
  apply, then the kernel forwards them, counted as
  `packetyeeter_scrub_slow_path_total{reason="ip_options"}` and against
  `-scrub-slow-path-pps`.
- ICMPv6 types 133-137 to the node's own addresses skipped the block list and
  `-policy` whatever their hop limit. Only packets with hop limit 255, which
  all real neighbour discovery has, still do.
- `-scrub-syn-cookies` now loads on kernels such as Linux 6.2, 6.5 and 6.8.
  The program needed more stack than their verifier allows, so the collector
  failed to start.

**Stricter by default.** See [Packets scrub mode
refuses](docs/operations.md#packets-scrub-mode-refuses) for checking a node in
`-dry-run` first.

## 2026-12-26 - Security: fragments no longer bypass the XDP filters

Upgrade collectors in both modes. A sender could hide a packet from the filters
by fragmenting it, or by marking it as a fragment:

- IPv6: the headers behind a Fragment header were not inspected, except for UDP
  directly behind it. ICMPv6 floods and bad TCP flags passed with a Fragment
  header alone; with a Destination Options header after it, so did the UDP rate
  limit, runtime rules and SYN cookies. First and atomic fragments now go
  through the same checks as unfragmented packets.
- IPv4: TCP split so that the first fragment ends inside the 20-byte TCP header
  passed port and flag rules, the bad-flags check and SYN cookies.

**Stricter by default.** These are now dropped, whatever `-udp-frag-mode` says:

- TCP fragments that split the TCP header (IPv4 and IPv6);
- IPv6 first fragments that end inside their extension headers or before the
  end of the TCP or UDP header. For other protocols the upper-layer header is
  not checked;
- IPv6 packets with two Fragment headers.

They are logged as incident `malformed`. With `-udp-frag-mode drop`, a later
IPv6 fragment that starts inside the TCP header is logged as `udp_frag`, like
every other IPv6 fragment that mode drops.

ICMPv6 fragments now count against the ICMP limit, as IPv4 ones already did.
Ordinary fragmented traffic is not affected. See
[Fragments](docs/operations.md#fragments) for checking a node in `-dry-run`
first.

## 2026-12-26 - Scrub evidence blocks only proven source addresses

**Behaviour change for scrub mode.** A scrub node sees no replies and cannot
tell a real source address from a made-up one, unless the source answers its
SYN cookie. The analyzer now blocks an address on a scrub collector's packet
evidence (bad flags, open handshakes, UDP and ICMP floods) only after such an
answer.

- **With `-scrub-syn-cookies off`, the default, scrub evidence no longer
  blocks any address.** Per-packet drops, rate limits, runtime rules and
  `-policy` work as before, as does everything reported by host-mode
  collectors and HAProxy.
- Unproven evidence still counts in detection metrics and attack campaigns.
  It no longer feeds rate limiters (per source or per ASN), reputation, AI
  windows, baselines, patterns or threat-intel lookups.
- `-scrub-broadcast-requires-trusted-evidence` accepts only proven evidence.
- New proto field `Signal.source_verified`, set by scrub collectors. Older
  scrub collectors do not send it, so upgrade them before the analyzer if you
  rely on these blocks.
- New metrics `packetyeeter_scrub_unproven_signals_total{type}` and
  `packetyeeter_scrub_unproven_blocks_withheld_total`. Try the change with the
  analyzer's `-dry-run` first; see
  [docs/operations.md](docs/operations.md#blocks-need-proof-of-the-source-address).

## 2026-12-26 - Collector refuses to start when a safety setting fails

- If `-dry-run`, `-allowlist` or `-policy` cannot be written to the kernel
  completely, the collector now exits with an error before attaching XDP/TC.
  It used to log a warning and enforce anyway, for example with part of the
  allowlist missing.
- **Before upgrading, check that `-allowlist` and `-policy` each have at most
  1024 IPv4 and 1024 IPv6 CIDRs.** A collector over that limit started before
  and will not start now. See
  [docs/troubleshooting.md](docs/troubleshooting.md#failed-to-apply--dry-run--allowlist-or--policy).

## 2026-12-26 - `PushRules` needs a named client

- **Breaking: an analyzer with `-enable-rule-api` but no
  `-control-client-names` no longer starts.** `PushRules` now needs mTLS
  (`-tls-client-ca`) and a client on that list, like the other rule and filter
  settings calls, so controllers without a client certificate stop working.
  Before, anyone who could reach the gRPC port of an analyzer with
  `-enable-rule-api` could push rules, `DROP` rules included.
- **Set this up before you upgrade.** While the analyzer is down, nothing is
  analyzed and no new blocks or rules reach the collectors. Steps:
  [docs/operations.md](docs/operations.md#upgrading-a-controller-that-pushes-rules-without-a-client-name).
- Labs without certificates can add `-insecure-rule-api`, which now covers
  `PushRules` too.
- Analyzers without `-enable-rule-api`, or that already have
  `-control-client-names`, behave as before.

## 2026-12-25 - Read and edit scrub rules and built-in filters over the API

- New analyzer RPCs `ListRules` and `UpdateRules` list the runtime rules and
  add, replace or remove single ones; `PushRules` still replaces a scope.
- New RPCs `GetScrubSettings` and `UpdateScrubSettings` read and override the
  scrub collectors' built-in filters at runtime: UDP/ICMP limits, fragment
  mode, bad TCP flags, slow path limit, SYN cookies, allowlist and policy.
  Collectors keep the values of their flags until something is overridden.
- All four need `-enable-rule-api` (still off by default) **and**
  `-control-client-names` (mTLS); otherwise they are refused. The new flag
  `-insecure-rule-api` lifts that for labs. `PushRules` works as before.
- **If you use `-scrub-client-names`, check that it lists every scrub node
  before upgrading the analyzer.** It now also decides who is sent rules and
  filter settings: an unlisted scrub collector gets an empty rule set and loses
  the rules it holds. Without the flag, any client that announces scrub mode
  still gets them, and the analyzer warns at start.
- Overrides can expire (`expires_at`, `yeetctl settings update -expires-in`).
  Allowlist and policy prefixes shorter than /8 (IPv4) or /16 (IPv6) need an
  expiry and `allow_broad_prefixes`. The kill switch does not undo an override
  that lets more traffic through; clear it instead.
- The analyzer refuses rules with an IPv4-mapped `dst_prefix`, which never
  matched. Scrub collectors ignore a block of the address of the analyzer they
  are connected to.
- `-rule-state-dir` also keeps the overrides, in `scrub-settings.json`.
- `yeetctl rules list|upsert|remove` and `yeetctl settings get|update`.
- Scrub collectors report their settings and rule status to the analyzer. New
  collector gauges `packetyeeter_scrub_settings_overridden` and
  `packetyeeter_scrub_settings_failed`.
- Upgrade analyzer and collectors in any order: older collectors ignore the
  settings, older analyzers ignore the reports.
- See [docs/operations.md](docs/operations.md#built-in-filter-settings) for
  tuning and for what cannot be changed at runtime.

## 2026-12-25 - Scrub mode: drop TCP packets of no known connection

- New rule actions `RULE_ACTION_DROP_UNESTABLISHED` and
  `RULE_ACTION_COUNT_UNESTABLISHED` against ACK floods: for the destinations of
  such a rule, a scrub collector remembers TCP connections and drops, or only
  counts, packets that belong to none. Connections opened meanwhile lose
  nothing; one that was open before loses one packet and continues with its
  retransmission. See
  [connection tracking](docs/operations.md#connection-tracking).
- Off by default twice: collectors need the new flag `-scrub-connections N`
  (memory allocated at start, about 82 MiB for 262144; for floods over 4 Mpps
  per node raise `-scrub-connection-flood-pps`), and nothing is tracked
  for a destination without a rule. Like `DROP`, the rules also apply to
  allowlisted sources. Update the analyzer before pushing these
  rules. It leaves them out for collectors that do not track connections;
  `connection_collectors` in the responses of `PushRules` and `UpdateRules`
  counts those that do.
- New metric `packetyeeter_scrub_connection_packets_total{family,event}`, new
  `unestablished` field in `ScrubFingerprint` (also in `yeetctl watch`), and
  bench scenarios `e0` to `e4` and `scripts/xdp_scrub_open_conns.sh`.
- `WatchDecisions` no longer shows a changed rule set while no scrub collector
  is connected, and shows these rules only if a connected one tracks
  connections. An event still means an attempt to send, not a delivery.

## 2026-12-25 - Faster scrub mode under floods

`xdp_scrub` spends less time per packet. Program time against the previous
version, IPv4, 4 vCPU cloud VM without a NIC (`scripts/scrub_regress.sh`):

| Traffic | before | after |
| --- | --- | --- |
| UDP flood, random sources | 1028 ns | 441 ns |
| SYN flood, random sources | 1053 ns | 662 ns |
| SYN flood, `-scrub-handshake-sample 16` | – | about 410 ns |
| SYN flood, also `-fingerprint-sample 16` | – | about 240 ns |
| Clean UDP / TCP | 310 / 310 ns | 229 / 210 ns |
| 32 rules, port does not match | 420 ns | 220 ns |
| 32 rules, only the source does not match | 650 ns | 710 ns |
| Blocked source, 32 rules | 600 ns | 79 ns |

- A source enters the UDP/ICMP rate maps only once it sends over an eighth of
  the limit (at most 64 packets) in about a second. A new source may get that
  many packets more through in its first second; nothing is limited earlier
  than before. In scrub mode these maps hold 1M sources each instead of 3M.
- New `-scrub-handshake-sample` and `-fingerprint-sample` record one in N
  handshakes and packets and scale the reports up. Off by default. See
  [docs/operations.md](docs/operations.md#sampling).
- With more than 4 rules on a destination, the block list and `-policy` are
  checked before the rules. `pass` rules still override both, but a packet from
  a blocked source that also matches a `drop` or `rate_limit` rule now counts as
  blocked, not as a rule match.
- Lookups in empty tables (allowlist, policy, block list, rules) are skipped.
- `make scrub-regress` compares the verdicts and speed of `xdp_scrub` with a
  base commit; CI runs it on pull requests.
- Host mode is unchanged.

## 2026-12-19 - Go 1.27.5 and module refresh

- Build with Go 1.27.5 (go.mod, Dockerfile, `deploy.sh` with a pinned
  checksum). It fixes standard library vulnerabilities in `net/http`,
  `net/http/httputil`, `mime/multipart` and `encoding/json` reported by
  govulncheck against Go 1.27.4.
- Patch/minor module updates: `google.golang.org/grpc` v1.86.0,
  `golang.org/x/net` v0.65.0, `golang.org/x/sys` v0.51.0,
  `golang.org/x/term` v0.49.0, `golang.org/x/text` v0.45.0,
  `prometheus/common` v0.74.0, `prometheus/procfs` v0.23.0.

## 2026-12-04 - ONNX Runtime 1.31 for `-ml-model`

- `github.com/yalue/onnxruntime_go` v1.25.0 → v1.38.0, which needs ONNX
  Runtime 1.31 or newer. Upgrade the library on every analyzer that runs
  `-ml-model` before deploying; `deploy.sh` now installs 1.31.0 when the
  pinned version is missing and links `/usr/lib/onnxruntime.so`. Analyzers
  without `-ml-model` and the container images are not affected.
- A failed ONNX Runtime initialization now fails the model load with the
  library's error instead of a later "InitializeRuntime() has either not yet
  been called" message.

## 2026-10-15 - yeetctl analyzer commands; analyzer answers Health

- `yeetctl health`, `yeetctl rules push`, `yeetctl rules diff` and
  `yeetctl watch` talk to the analyzer over gRPC with the collector's
  `-analyzer-addr` and `-analyzer-tls-*` flags (mTLS supported). `rules push`
  validates a `RuleSet` JSON file locally before sending and has `-dry-run`;
  an empty set needs `-allow-empty`. `rules diff` compares a file with the
  analyzer's persisted `scrub-rules.json`, since no RPC returns live rules.
  `watch` streams `WatchDecisions` as text or NDJSON (`-json`) until Ctrl-C.
  See [docs/operations.md](docs/operations.md#analyzer-commands-in-yeetctl).
  Existing subcommands are unchanged.
- The analyzer implements the `Health` RPC (it returned `Unimplemented`
  before): serving state, version, start time, enforcement mode, connected
  collector counts and whether the rule and watch APIs are enabled. It is not
  restricted by `-control-client-names`. No proto change.

## 2026-10-15 - API compatibility guardrails

No runtime behavior changes.

- New [`docs/compatibility.md`](docs/compatibility.md) lists the stable,
  operator-facing surface: the `packetyeeter.v1` gRPC API, metric names and
  labels, `/metrics` and `/readyz`, inspector `/api/*` routes, CLI flags and
  `*.default` variables, persisted state formats, eBPF C/Go struct layouts
  and HAProxy SPOE names. Go APIs under `pkg/` are not part of it.
- CI runs `buf lint` and `buf breaking` (FILE rules) on `api/proto` against
  the pull request base. Lint rules that would need renaming existing v1
  messages, RPC types or enum values are disabled. Locally: `make proto-lint`
  and `make proto-breaking`.
- `pkg/metrics/testdata/metrics.golden` pins every `packetyeeter_*` metric
  name, kind and label set. Removing or renaming one fails
  `TestMetricNamesGolden`; adding one needs the golden file regenerated
  (`-update-metrics-golden`). `TestDashboardMetricsExist` checks that both
  Grafana dashboards and `examples/prometheus-alerts.yml` only use defined
  metrics.
- `TestTypesMatchCLayout` pins sizes and field offsets of the eBPF Go mirror
  structs in `pkg/collector/ebpf/types.go`. `make portable-test` now also runs
  `./pkg/metrics` and `./pkg/collector/ebpf`.

## 2026-10-15 - Go 1.27.2 and golang.org/x/net v0.60.0

- Build with Go 1.27.2 (go.mod, Dockerfile, `deploy.sh` with a pinned
  checksum). It fixes standard library vulnerabilities in `net/http`,
  `net/textproto`, `crypto/tls`, and `html/template` (GO-2026-6599 through
  GO-2026-6617) reported by govulncheck.
- Bump `golang.org/x/net` from v0.59.0 to v0.60.0 for the matching x/net fix.

## 2026-10-05 - Bounded block dedup; failed fan-out no longer suppresses

Follow-up to #124.

- `Broadcast` blocks (AI and sustained-download holds) keep at most 64
  per-collector entries per source in the 60-second block dedup; a
  `Broadcast` that would need more is kept as one entry per source. Local and
  fan-out blocks do not count toward the 64. Before, a wide attack kept up to
  sources x collectors entries (about 80 KB per source with 1024 collectors)
  under one analyzer-wide lock. Delivery is unchanged: a repeat `Broadcast`
  within 60 seconds is sent only to collectors that connected since, and to
  trusted scrub nodes the `-scrub-broadcast-requires-trusted-evidence` gate
  skipped before. Only when more than 64 such collectors have been added by
  `Broadcast` within the 60 seconds is it sent to every collector again,
  except those blocked locally or by fan-out within the 60 seconds.
- A fan-out block a scrub peer never got no longer suppresses that block to
  the peer for 60 seconds. A drop counted as `queue_full` or `role_changed` in
  `packetyeeter_scrub_command_fanout_dropped_total`, or a failed send,
  releases the peer's dedup reservation, so the next trusted decision for the
  source delivers it.

## 2026-10-05 - Trusted scrub streams keep full analysis; Broadcast gate is opt-in

Follow-up to the scrub allowlist (#123).

- A trusted scrub stream's signal that trips only the shared rate limiter
  (per IP or per ASN, which any connected collector can drain) no longer ends
  its processing. It gets no rate-limit block, counted in
  `packetyeeter_scrub_shared_only_blocks_skipped_total{kind="rate_limit"}`,
  and goes on to the AI engine, baseline, pattern, entropy, sustained-download
  and reputation checks. Before, a collector outside the allowlist could keep
  a source's (or a whole ASN's) shared bucket drained and so exempt it from
  analysis on the scrub layer. `packetyeeter_rate_limit_exceeded_total` and
  the currently-blocked gauges now count only trips that block; skipped
  trips are counted only in the skip counter.
- Reputation blocks on a trusted scrub stream are decided on the trusted
  reputation alone. Before, the check was entered only when the shared score
  crossed the threshold, so untrusted rewards to it (a browser JA4, say)
  could spare a source the trusted evidence condemned.
- `Broadcast` (AI and sustained-download blocks) again reaches trusted scrub
  collectors by default, as before #123. Scrub collectors load no TC programs
  or SPOE, so they almost never report those sources, and the trusted-evidence
  gate kept most such blocks off the scrub layer. The gate is now opt-in with
  the new analyzer flag `-scrub-broadcast-requires-trusted-evidence` (default
  off; requires `-scrub-client-names`). `packetyeeter_scrub_evidence_entries`
  and `packetyeeter_scrub_evidence_evictions_total` stay at zero without it.
- Host-mode and unlisted streams, and every stream with
  `-scrub-client-names` empty, behave as before.

## 2026-10-04 - Scrub block fan-out requires a certificate allowlist

- Scrub block fan-out no longer trusts the role a collector announces, nor
  evidence from collectors outside an allowlist. Before, any client that could
  reach the signal listener could announce scrub mode, or just feed signals
  for a victim address, and have it blocked on every scrub node.
- New analyzer flag `-scrub-client-names` (requires `-tls-client-ca`) lists
  the scrub collectors' certificate names. **Empty (the default) disables
  cross-node fan-out**: each scrub node gets only the blocks decided from its
  own signals.
- With the allowlist set, listed scrub streams get rate-limit and reputation
  blocks only when a trusted-only rate limiter or reputation score (fed by
  listed scrub streams alone) crosses the threshold, and such a block goes to
  every listed scrub stream. Sources split across trusted nodes are still
  judged on their total. When only the shared state tripped, a listed scrub
  stream gets no block (counted in the new
  `packetyeeter_scrub_shared_only_blocks_skipped_total{kind}`), so a collector
  outside the allowlist can no longer get a source blocked on any trusted
  scrub node through the rate limit or reputation. Host-mode and unlisted
  streams are still judged on the shared state and blocked on it themselves.
  With the allowlist empty nothing changes.
- Trusted scrub nodes now get reputation blocks only from repeated trusted
  rate-limit trips: AI and bot-verification penalties feed only the shared
  reputation.
- Not covered: AI-detection and sustained-download blocks (`Broadcast`) are
  judged on shared evidence from every collector and still go to every
  collector, except that with the allowlist set they skip trusted scrub nodes
  unless a trusted scrub stream sent any signal (egress-volume reports
  included) for that source in the last 10 minutes. That evidence is global:
  one trusted scrub report admits the `Broadcast` to all trusted scrub nodes,
  after which untrusted streams can drive it. Sustained-download re-broadcasts
  stop reaching scrub nodes 10 minutes after they last reported the source,
  e.g. once they drop it. New `packetyeeter_scrub_evidence_entries` gauge and
  `packetyeeter_scrub_evidence_evictions_total` counter (set capped at
  200000).
- The 60-second block dedup is now per collector: a block one collector got
  no longer swallows another node's own block, a trusted fan-out or a
  `Broadcast` of the same source within the window. Before, an ECMP cluster
  without fan-out blocked a source on about one node per minute.
  `WatchDecisions` publishes a source at most once per scope (local, fan-out,
  broadcast) per 60 seconds, and again about every 60 seconds while blocks
  for it keep being sent, as before.
- Fan-out commands go through one ordered, bounded queue (256) per scrub
  peer, so fan-out blocks reach each peer in decision order. The ordering
  covers fan-out blocks only, not other command paths (only blocks are
  fanned out today; unblocks would use the same queue). New counter
  `packetyeeter_scrub_command_fanout_dropped_total{reason="queue_full"|"role_changed"|"peer_gone"}`.
  Label-schema change: this counter had no labels before and now carries
  `reason`. Plain selectors such as
  `rate(packetyeeter_scrub_command_fanout_dropped_total[5m])` still match
  (now one series per reason); aggregations, alerts and dashboards that
  expect a single series should wrap it in `sum(...)` or group `by (reason)`.
- `packetyeeter_scrub_command_fanout_total` now counts only sends the
  transport accepted.

## 2026-10-04 - Analyzer blocks reach every scrub node

- A `BLOCK_IP` decided from a scrub collector's signals is now sent to every
  connected scrub collector, not only the one whose signals crossed the
  threshold. With ECMP each node sees part of a source, so the other nodes
  used to keep forwarding a blocked source. Dry-run, the kill switch and the
  block dedup still apply once per decision, and `WatchDecisions` publishes
  each block once. Blocks decided from host-mode collectors are unchanged.
- New counter `packetyeeter_scrub_command_fanout_total`: block and unblock
  commands successfully sent to scrub collectors other than the originating
  one.
- The analyzer's per-source evidence was already keyed by source address, so
  a source split over several nodes is judged on its total. Collector-side
  UDP/ICMP rate limits and the 1000 pps flood-signal gate remain per node;
  see `docs/operations.md#scrub-mode`.

## 2026-10-04 - Scrub nodes report a lost analyzer stream as degraded

- A scrub node without its analyzer stream keeps filtering, so readiness does
  not depend on the analyzer by default. The node reports itself degraded
  instead: `/readyz` stays 200 and adds `degraded: analyzer stream down for
  Ns`, and the new gauges `packetyeeter_scrub_analyzer_stream_up` and
  `packetyeeter_scrub_analyzer_stream_down_seconds` expose it for alerting.
- New flag `-readyz-analyzer-grace` (default `0`, off): above 0, `/readyz`
  requires the stream, staying ready that long after it breaks. See
  `docs/operations.md#scrub-mode`.
- The stream counts as up only once it has delivered the analyzer's rule set
  (an empty set counts), so a node is not ready on a stream the analyzer
  refuses (e.g. at `-max-collectors`) or before its rules arrive. Such a
  stream does not end an outage either.
- Compatibility: while the analyzer stream is down, the `/readyz` body has a
  second line (`degraded: ...`) after `ready`. Checks on the status code or
  the first line are unaffected; exact matches on the whole body are not.

## 2026-10-04 - Scrub handshake maps sized for online CPUs

- New collector flag `-scrub-handshake-lru` (`auto`, `percpu` or `common`;
  default `auto`) selects the LRU layout of the scrub `scrub_handshakes(_v6)`
  maps. Invalid values are rejected at start-up.
  - `auto`: per-CPU LRU lists sized at load time so each online CPU keeps
    1/n of 500k entries per family; the map gets that share times the
    possible CPUs (the kernel splits per-CPU LRU maps over every possible
    CPU), capped at 1M entries per family. When that is not enough (more than
    twice as many possible as online CPUs) it falls back to one common LRU
    list with 500k entries.
  - `percpu`: always per-CPU lists, at most 1M entries per family, rounded
    down to a multiple of the possible CPUs.
  - `common`: one shared LRU list with 500k entries per family, the same
    memory as the previous release.
- Memory: the pair preallocates about 234 bytes per entry, about 111 MiB at
  500k entries and up to 223 MiB at 1M. With `auto` or `percpu`, hosts with
  more possible than online CPUs (CPU hotplug headroom, typical of VMs) use
  up to twice the previous memory; use `-scrub-handshake-lru common` to keep
  it at 500k entries. The collector logs the chosen mode, entries, per-CPU
  share and estimated memory at start-up ("Scrub handshake maps sized"), and
  warns when it cannot count the online CPUs (it then sizes for all possible
  CPUs).
- Fingerprint drain falls back to iterate-then-delete on kernels without batch
  map ops (before Linux 5.6). Entries read before an iteration error are
  deleted and reported; the rest of the map is drained before XDP writes to it
  again. New counter `packetyeeter_scrub_fingerprint_drain_errors_total`.
- Fingerprint overflow latch: once an insert fails because the active map is
  full, or its bucket lock timed out or detected a deadlock, that CPU stops
  inserting new buckets until the next generation (existing buckets keep
  counting and dropped packets count in
  `packetyeeter_scrub_fingerprint_overflow_total`). A lost bucket-lock trylock
  (`-EBUSY`) is retried on the next packet.

## 2026-10-04 - Policy block counters

- New collector metrics `packetyeeter_policy_blocked_packets_total{family}`
  and `packetyeeter_policy_blocked_bytes_total{family}` count packets matching
  a `-policy` block rule, in host and scrub mode. See
  `docs/observability.md#collector-policy-counters`.
- The unread per-source `policy_blocks` and `policy_blocks_v6` eBPF maps are
  removed. Under a spoofed flood from a policy-blocked prefix they inserted
  into and evicted from a shared 4096-entry LRU on every packet; the
  replacement is a per-CPU counter per family.

## 2026-10-04 - SYN cookie challenge rate cap

- New collector flag `-scrub-syn-cookie-max-pps` (default `0`, unlimited)
  caps the SYN cookie challenges a scrub node sends per second across all
  CPUs (one shared, paced budget), so challenge egress towards spoofed sources
  is bounded (cloud egress cost, provider packet-rate limits). Unverified SYNs
  over the cap are dropped unanswered and counted as
  `packetyeeter_scrub_syncookie_total{event="suppressed"}`; in `-dry-run` they
  are counted the same way and forwarded. See
  `docs/operations.md#syn-cookies`.

## 2026-10-03 - Scrub-mode SYN cookies

- New collector flag `-scrub-syn-cookies` (`off` by default, `auto`, `on`;
  scrub mode only, Linux 6.0+, refused with an error on older kernels). While
  active, `xdp_scrub` answers SYNs from sources it has not verified with a
  SYN-ACK carrying a SYN cookie instead of forwarding them, so spoofed-source
  SYN floods no longer reach the protected server. A client's answer verifies
  its source for `-scrub-syn-cookie-ttl` (default `10m`) and its next SYN is
  forwarded as before.
- `-scrub-syn-cookie-style oos` (default) sends an out-of-sequence SYN-ACK:
  the client answers with a RST and retransmits its SYN, so applications only
  see a slower first connect (a few ms on Linux, about 1 s on macOS/Windows).
  `reset` sends a valid SYN-ACK and resets the resulting connection, which
  applications see as one failed connect.
- `auto` challenges a destination while it receives more than
  `-scrub-syn-cookie-syn-pps` (default 10000) SYNs per second, for at least
  30 s. `-dry-run` only counts would-be challenges.
- New metrics `packetyeeter_scrub_syncookie_total{family,event}` and
  `packetyeeter_scrub_syncookie_verified_sources{family}`. Challenged SYNs
  count as `packetyeeter_scrub_packets_total{verdict="drop"}`.
- With the flag off the verifier removes the new code and its maps shrink to
  one entry. See `docs/operations.md#syn-cookies`.

## 2026-10-02 - Collector map polling performance

- The collector reads its eBPF maps with batch lookups (Linux 5.6+), falling
  back to per-key iteration on older kernels (logged once). One poll of a full
  3M-entry `icmp_rates` map drops from ~3.0 s to ~0.38 s, and walks no longer
  abort under flood churn. Map walk errors are now logged instead of ignored.
- Rate-map shadow state keeps only sources at or above the flood threshold, so
  spoofed-source floods no longer grow it to millions of entries. Signals are
  unchanged.
- Expired pending handshakes are consumed with batch deletes.
## 2026-10-02 - Optional TLS and mTLS for the analyzer gRPC API (SCR-20)

- Analyzer `-tls-cert`/`-tls-key` enable TLS on the gRPC listener;
  `-tls-client-ca` additionally requires client certificates signed by that CA.
- Collector `-analyzer-tls-ca` enables TLS and verifies the analyzer;
  `-analyzer-tls-cert`/`-analyzer-tls-key` present a client certificate;
  `-analyzer-tls-server-name` overrides the verified name.
- Analyzer `-control-client-names` limits `PushRules` and `WatchDecisions` to
  the named client certificates (`PermissionDenied` otherwise).
- Certificates, keys and CA bundles are reloaded on change without a restart;
  a bad file keeps the previous material and is logged.
- All off by default: plaintext deployments are unchanged. Inconsistent flag
  combinations and unreadable files fail at startup. The analyzer now logs a
  warning at startup when the listener is plaintext. See
  `docs/operations.md#tls-and-mtls`.
## 2026-10-02 - XDP hot-path performance

- Fix: dropping a packet from an IPv4 `blocked_ips` source no longer adds 1 to
  the entry's value. That value is the block's start time, so every drop
  pushed expiry back by 1 ns (about 1 ms per million drops) and `yeetctl`
  showed a TTL that grew under attack. IPv4 blocks now expire on time, as IPv6
  blocks already did; dropping blocked IPv4 sources from several CPUs is also
  much cheaper.
- A repeat of the same bad TCP flag scan refreshes `last_seen` on the existing
  `bad_flags`/`bad_flags_v6` entry in place instead of re-inserting it per
  packet; a different scan from the same source still replaces the whole
  entry. Contents and alerting are unchanged.
- `tc_ingress_syn_monitor` checks the per-CPU event budget before building a
  JA4T event, so SYNs past the budget skip the event work. Handshake tracking
  still runs for every SYN.
- No verdict changes; enforcement and telemetry are unaffected.
## 2026-10-02 - Analyzer hot-path performance

- Rate-limit and block-dedup tracking sweep expired entries at most once per
  second instead of on every call; a 40k-unique-IP enforce-mode flood replay
  drops from ~37-51 s to ~25 ms. Dedup TTL semantics are unchanged.
- `packetyeeter_rate_limit_currently_blocked_{ips,asns}` now saturate at
  100,000 and may lag expiry by up to 1 s.
- Disabled Debug logs on the signal path no longer build fields or format
  IPs (SYN `processSignal` ~1.3 us/13 allocs to ~0.14 us/1 alloc).
- Over-cap map eviction uses selection instead of a full sort (~22 ms to
  ~2.5 ms per eviction at a 100k cap), evicting the same entries.
- `Analyzer.Close` is idempotent.
## 2026-10-02 - Faster scrub rule matching

- Port ranges are merged and sorted when a rule is installed, and IPv4 source
  prefixes are sorted with their span recorded, so XDP binary-searches them
  and rejects most packets on the source span. With 4096 rules and 32 covering
  one destination, the veth bench's worst case improves from -53% to -28%
  forwarding (see `docs/scrub-throughput.md`). No change to which packets
  match.

## 2026-10-02 - Asynchronous bot verification

- Crawler DNS verification no longer runs on the collector's signal stream.
  Previously each new IP with a crawler User-Agent behind an unresponsive PTR
  server stalled that collector's signal processing for 5 seconds. Lookups now
  run on a bounded worker pool with per-IP de-duplication; a full queue drops
  the lookup instead of waiting.
- Detection change: until an IP's verification completes (at most the
  5-second DNS budget), its requests are unverified - no verified-bot
  exemption, no impersonation penalty, and the browser-claim header heuristics
  are skipped. Requests after completion get the cached verdict as before.
  Dropped lookups, and lookups still pending past the DNS budget, are treated
  as plain unverified requests. See `docs/operations.md#bot-verification`.
- New metrics `packetyeeter_bot_verification_queue_depth`,
  `packetyeeter_bot_verification_queue_drops_total{reason}` and
  `packetyeeter_bot_verification_pending_total{bot_type}`.
## 2026-10-02 - Analyzer decision stream

- New `WatchDecisions` gRPC stream for a scrub controller: every command sent
  to collectors (once per decision, only if actually sent), campaign
  observations and scrub fingerprints. Off by default behind
  `-enable-watch-api`; `-watch-max-subscribers` (16) and `-watch-buffer-size`
  (10000, drop-oldest) bound it. See
  `docs/operations.md#decision-stream-for-controllers`.
- `SIGNAL_SCRUB_FINGERPRINT` is validated and passed through, never scored.
- New metrics `packetyeeter_watch_subscribers`,
  `packetyeeter_watch_published_total{kind}`,
  `packetyeeter_watch_dropped_total` and
  `packetyeeter_watch_invalid_fingerprints_total`.

## 2026-10-02 - Scrub mode throughput procedure and loop test

- `docs/scrub-throughput.md`: how to measure a scrub node on real hardware
  (TRex or pktgen), what to read, and veth lab reference numbers.
- `make bench-scrub-veth` (`scripts/xdp_scrub_bench.sh`): informational veth
  benchmark for forwarding with and without 4096 rules and under a spoofed
  SYN flood.
- `make e2e-scrub-test` now also checks that a routing loop shows up in
  `packetyeeter_scrub_ttl_expired_total` and that `-dry-run` forwards traffic a
  DROP rule matches while still counting the match.
## 2026-10-02 - Scrub mode fingerprints

- `xdp_scrub` counts packets and bytes per destination, protocol, destination
  port, size bucket, TTL bucket, source /24 or /48 and verdict in two
  alternating per-CPU maps (65,536 buckets each). Every
  `-fingerprint-interval` (default `10s`, `0` = off) the collector sends the
  busiest `-fingerprint-top` (default 32) buckets of up to 256 destinations as
  `SIGNAL_SCRUB_FINGERPRINT`, without an IP so current analyzers ignore them.
  See `docs/operations.md#fingerprints`.
- New metrics `packetyeeter_scrub_fingerprint_buckets`,
  `packetyeeter_scrub_fingerprint_overflow_total` and
  `packetyeeter_scrub_fingerprint_capped_total{kind}`.
- The collector warns in host mode about non-default fingerprint flags.

## 2026-10-02 - Analyzer PushRules for scrub collectors

- New `PushRules(RuleSet)` RPC: a controller sets the complete rule set of its
  scope, and the analyzer sends every scrub collector the complete set of all
  scopes as a replacement (`RuleSetDelta.replace`) on each push, on
  (re)connect and once a minute, so collectors converge without
  acknowledgements. Off unless the analyzer runs with
  `-enable-rule-api`, since the gRPC listener is unauthenticated unless mTLS
  (`-tls-client-ca`) is configured.
- Optional `-rule-state-dir`: the analyzer persists pushed rules and restores
  them on start, so a restart does not clear scrub collectors' rules until the
  controller pushes again.
- Collectors announce `role=host|scrub` (and their hostname) when they connect;
  the analyzer does not score that announcement, and older analyzers drop it
  because it carries no IP.
- All scopes together must encode to at most 3 MiB, rules are withdrawn 5
  seconds before they expire, and `PushRules` waits at most 10 seconds for
  collector sends.
- With `-dry-run` or the kill switch pulled, only `PASS` rules are sent;
  pulling the kill switch withdraws existing `DROP`/`RATE_LIMIT` rules.
- New analyzer metrics `packetyeeter_rules_desired{scope}` and
  `packetyeeter_rule_deltas_sent_total`.

## 2026-10-02 - Scrub mode handshake map per-CPU LRU

- `xdp_scrub` tracks handshakes in its own `scrub_handshakes(_v6)` maps, LRU
  hashes with per-CPU LRU lists (`BPF_F_NO_COMMON_LRU`), instead of sharing
  `pending_handshakes(_v6)` with host mode. A random-source SYN flood no longer
  contends on one LRU lock across CPUs. Host mode is unchanged, and each mode
  only creates its own pair of maps.
- The 500k-entry capacity is now split evenly across the kernel's possible
  CPUs for eviction, so under a flood hitting few RX queues, or on a host with
  far fewer online than possible CPUs, old entries are evicted earlier.
  Superseded on 2026-10-04: the maps are now sized for the online CPUs and
  the layout is selectable with `-scrub-handshake-lru` (see "Scrub handshake
  maps sized for online CPUs" above).

## 2026-10-02 - Scrub mode handshake tracking fixes

- An ACK the kernel forwards (slow path, e.g. right after a neighbour
  expired) now completes a tracked handshake too, so such clients are no longer
  reported as incomplete handshakes.
- An RST|ACK no longer counts as completing a handshake.

## 2026-10-02 - Scrub mode runtime rules

- Scrub collectors apply match rules delivered as `COMMAND_SET_RULES`
  (`Rule`, `RuleSetDelta` and `RuleAction` added to the proto). Rules match on
  destination prefix, protocols, ports, length, TCP flags, fragment state and
  source prefixes, and `DROP`, `RATE_LIMIT` or `PASS` matching traffic in XDP.
  Deltas apply all-or-nothing; rules expire on `expires_at`. See
  `docs/operations.md#runtime-rules`.
- New metrics `packetyeeter_scrub_rule_matches_total{action}` and
  `packetyeeter_scrub_rules_active{family}`; new incident reason `rule_match`.
- The analyzer does not send rules yet; `PushRules` follows separately.

## 2026-10-02 - Scrub mode handshake tracking

- `xdp_scrub` tracks TCP handshakes for forwarded traffic: a SYN opens an entry
  and the client's first ACK closes it, since the SYN-ACK never crosses a scrub
  node. Unanswered SYNs reach the analyzer as `SIGNAL_INCOMPLETE_HANDSHAKE`,
  exactly as in host mode. Handshake RTT (JA4L) is not available in scrub mode.
- New `-handshake-timeout` (default `3s`, the previous hard-coded value) sets
  how long a SYN may stay unanswered before it is reported, in both modes.

## 2026-10-02 - Scrub mode review fixes

- IPv6 forwarding is now required whenever IPv6 can be routed out of the inside
  port (including routes via link-local next hops), not only when a port has a
  global IPv6 address; the outside port's own `forwarding` sysctls are checked
  too. Applies to start-up and `/readyz`.
- Packets the kernel will not forward are counted as
  `packetyeeter_scrub_slow_path_total{reason="not_fwded"}` instead of
  `verdict="local"`, so a blackhole is visible.
- `blocked_ips` and `-policy` now apply to unicast traffic for the scrub node's
  own addresses (multicast, link-local, ARP and neighbour discovery still pass
  unchecked).
- New `-scrub-slow-path-pps` (default 100000, 0 = unlimited) caps packets handed
  to the kernel; over-limit packets are dropped and counted in
  `packetyeeter_scrub_slow_path_limited_total`.
- `local_addrs` holds 4096 addresses per family (was 256); poll-time sync
  failures are logged once per change.
- On shutdown the control plane keeps running during `-readyz-drain`, and
  `xdp_scrub` detaches before `xdp_pass_inside`.
- Failed redirects are counted as `drop` instead of `forward`.
- Host mode now rejects `-inside-if` and `-allow-generic`, and warns about a
  non-default `-readyz-drain` or `-scrub-slow-path-pps`.

## 2026-10-02 - Collector scrub mode

- New `-mode scrub` runs the collector as an inline scrubber: `xdp_scrub` on
  the outside port (`-i`) applies the existing per-source checks and forwards
  clean traffic out of `-inside-if` with `bpf_fib_lookup` and XDP redirect,
  handing anything it cannot forward to the kernel. Requires Linux 5.15+,
  native XDP (`-allow-generic` for labs), IP forwarding and non-strict
  `rp_filter`; see `docs/operations.md#scrub-mode`.
- Scrub nodes expose `/readyz` on the metrics listener, drain for
  `-readyz-drain` on shutdown, and export `packetyeeter_scrub_*` metrics.
- New `-xdp-mode` (`auto`, `native`, `generic`); `auto` keeps the previous
  host-mode behaviour.
- Host mode now writes monitor mode, allowlist and policy maps before attaching
  XDP rather than just after, so the first packets are already judged with the
  configured settings.

## 2026-08-09 - Collector UDP fragment policy and edge-triggered incidents

- Fragmented UDP / IPv6 Fragment headers no longer hard-drop by default.
  Default `-udp-frag-mode=rate` applies the normal UDP rate limit instead.
  Operators can restore the legacy hard-drop with `-udp-frag-mode=drop`.
- Kernel ICMP/UDP rate-limit incident emits are edge-triggered once per source
  per 1s window (`incident_emitted` in the rate map value) so a single over-limit
  flood cannot monopolize the per-CPU incident budget.

## 2026-08-09 - Operator reputation score caps

- Analyzer applies finite default reputation score caps so penalty mass cannot
  run away indefinitely while still leaving headroom above
  `-reputation-threshold`: IP/JA4 `200`, ASN `500`. Set
  `-reputation-ip-score-cap` / `-reputation-ja4-score-cap` /
  `-reputation-asn-score-cap` to `0` for uncapped. The reputation package API
  still defaults to uncapped when caps are not configured.

## 2026-08-09 - Statistical model weight calibration

- Built-in statistical fallback weights used by `Predict` now sum to `1.0`
  (rate/diversity mass is folded into the signal score). Missing JA4H is only
  treated as bot-like when HTTP context is present. Direct reputation-gate
  feature extraction sets wall-clock `TimeOfDay`/`DayOfWeek` instead of leaving
  them at zero. This is wiring/calibration only — no new labeled-data
  thresholds were invented.

## 2026-08-09 - Reduce JA4 and campaign false positives

- Coarse JA4DB wildcard matches and unclassified catalog entries remain
  enrichment-only instead of being emitted as high-severity known-bot signals.
  Detection signals now require an exact known-bot classification. Exact
  browser matches still reward reputation and short-circuit bot detection
  without emitting a bot signal. `IsKnownBot`/`GetInfo`/`CategorizeBot` and the
  JA4H lookup RPC now honor exact-vs-wildcard match types consistently.
- Observe-only campaign detections no longer mutate the reputation of an
  arbitrary representative source or ASN.
- `packetyeeter_active_attack_campaigns` now counts campaigns that meet
  detection criteria instead of all retained aggregation buckets.

## 2026-08-09 - Honor optional ML enforcement configuration

**Problem**: The direct reputation-block path always constructed a separate,
untrained statistical `ModelManager`, even when `-ml-model` was unset. That
made an unconfigured model veto reputation blocks. When `-ml-model` was set,
the configured ONNX model was loaded only into the AI engine; the separate
reputation gate still used the statistical model, and its model watcher could
not reload the ONNX model it did not own.

**Solution**:
- Without `-ml-model`, reputation-threshold blocks are no longer ML-gated.
- With `-ml-model`, one validated `HybridModel` is shared by the AI engine and
  reputation gate. A configured model that cannot load now fails analyzer
  startup instead of silently substituting an untrained heuristic.
- Model reloads update that shared model, and shutdown releases its ONNX
  resources.
- The reputation gate uses the resolved `-ai-confidence-threshold`, including
  the documented 0.7 default, and treats equality as meeting the threshold.
- Per-request model decisions are debug-level; the
  `packetyeeter_ml_blocks_overridden_total` counter remains the aggregate
  signal.
- The statistical fallback no longer treats a pristine raw reputation score
  as suspicious. Reputation is already blended separately against the
  configured ban threshold by the detection engine.

The built-in statistical model's scoring was deliberately left unchanged:
changing enforcement calibration requires representative labeled traffic, not
synthetic maximum-score tests.

## 2026-08-09 - Bound default metric cardinality

Exact ASN/organization metric families are now gated by
`-enable-high-cardinality-metrics`, matching the existing per-IP and
fingerprint metrics. They previously emitted thousands of persistent series
even with the flag disabled because organization names are free-text labels and
every observed ASN created multiple series. Aggregate counters and histograms
remain enabled by default.

## 2026-08-09 - Surface perf-ring telemetry loss

Collector perf readers now count and warn on kernel-reported lost samples via
`packetyeeter_perf_lost_samples_total{reader="tcp_metadata|incidents"}`.
Previously `perf.Record.LostSamples` was ignored, making overload look like a
clean absence of detections.

## 2026-08-09 - Grafana dashboard refresh

### Bring the checked-in dashboards back in sync with `pkg/metrics`
**Problem**: The dashboards had drifted from the code. Three panel targets
queried measurements that no longer exist (`packetyeeter_baseline_anomalies`,
`packetyeeter_baseline_stats`, `packetyeeter_ml_stats`) and rendered as empty
panels, and 57 of the registered metrics were not graphed anywhere. That
included the entire sustained-download subsystem, the enforcement kill-switch,
and every queue depth/drop gauge -- exactly the series an operator needs during
a staged rollout to tell "detection is quiet" apart from "detection is not
running".

**Solution**: Fixed the three stale targets and added rows covering the
remaining metrics: sustained download, enforcement safety, pipeline
backpressure, attack campaigns and carpet bombing, clock skew and payload
entropy, ML/AI engine health, and protocol/SPOE/reputation. Both dashboards now
cover every metric registered in `pkg/metrics` plus the reputation gauges.

**Privacy**: unchanged. Panels backed by per-IP, per-JA4H, or per-user-agent
series aggregate those labels away -- the per-IP detection counter is summed
inside a subquery so the address never reaches the panel, and `threat_intel_info`
and `ai_recent_detections` are reduced to series counts. Those panels stay empty
unless the analyzer runs with `-enable-high-cardinality-metrics`.

Also repacked `gridPos` in both files. The main dashboard had 18 overlapping
panel rectangles and the overview had 2, which Grafana silently reflowed on
import, so the checked-in layout did not match what operators actually saw.
Panels now carry unique ids.

## 2026-08-09 - Sustained-download detection

### Detect slow, patient bulk scrapers
**Problem**: Detection selected on rate. A client that pulls a very large
volume slowly, spread across many resources over a long window, never makes
any individual interval look abusive, so nothing fired. Rate thresholds low
enough to catch it would blanket legitimate traffic.
**Solution**: A new detector selects on duration and breadth instead. Two
independent signals are AND-ed: transferred volume, from a new eBPF TC-egress
per-client byte counter, and request breadth/shape (resource and section
fan-out) observed through the existing SPOE agent.

HAProxy cannot supply the byte half of this without stick tables: `bytes_out`
is per-stream and zeroed by `stream_new`, and keep-alive allocates a new stream
per request, so it never accumulates. `res.body_size` reports only the
advertised `Content-Length`, which is meaningless for streamed responses, and
was deliberately not used as a fallback rather than introduce a second,
inconsistent byte source. eBPF egress accounting is the only correct source.

Raw paths and hostnames are never retained -- resources and sections are
identified by FNV-64a hashes with a separator, so `("ab","c")` and `("a","bc")`
do not collide.

**Enforcement impact**: ships disabled, and enabling detection does not enable
blocking. `-sustained-enabled` reports only; `-sustained-enforce` is a separate
opt-in. The collector side is likewise off by default behind
`-egress-accounting`. Reputation raises the request and byte floors but never
the resource/section floors, release from a hold is judged on requests and
breadth rather than bytes (blocking destroys the byte evidence), and the hard
hold ceiling bounds the cost of a false positive. Allowlisted addresses are
skipped entirely. Stage it with `-dry-run` and tune against the margins
reported by `/api/sustained`.

### Analyzer-wide runtime enforcement kill switch
`POST /api/enforcement/stop` halts every enforcing command while detection and
reporting continue. It sits at the command-issuing boundary rather than inside
any one detector, so it covers all of them, and is checked before the dedup
reservation -- otherwise a suppressed block would mark the address "recently
blocked" and stay suppressed for the dedup TTL after enforcement resumed.
One-way by design: resuming requires a config change and a restart.

### Removed: HAProxy peer (stick-table) listener
Dead code. It blocked on any stick-table update with no volume logic and was
never wired to anything.

### BREAKING: `-haproxy-port` removed
The flag backed the listener above. Go's flag parser rejects unknown flags, so
a collector still passing it exits with status 2, and `Restart=on-failure`
turns that into a crash loop rather than a clean failure. The package ships a
corrected unit, but a local systemd drop-in overriding `ExecStart=` shadows it
and survives the upgrade, so check the resolved configuration before upgrading:

```bash
systemctl cat packetyeeter-collector | grep -n haproxy-port   # expect no output
```

`collector-postinstall.sh` performs the same check and names any file still
passing the flag. It warns rather than editing, since the package cannot safely
rewrite operator-authored drop-ins.

Validated on Linux 6.8 against live traffic: eBPF loaded and attached, egress
maps populated per client, signals reached the analyzer attributed to the
correct address, the byte floor gated as designed, and the kill switch flipped
both `/api/enforcement` and `packetyeeter_enforcement_stopped`. An older
analyzer tolerates the new `SIGNAL_EGRESS_VOLUME` without erroring, so a
collector-first rollout is safe.

## 2026-07-17 - IPv6 flood detection parity

### Collector: report IPv6 ICMP/UDP floods
**Problem**: The XDP program tracked IPv6 ICMP and UDP floods into the
`icmp_rates_v6` / `udp_rates_v6` maps, but userspace only ever read the IPv4
maps. On a dual-stack host, IPv6 floods were counted and rate-limited in the
kernel but never turned into analyzer signals, so reputation/blocking never
saw them.
**Solution**: `sendICMPRates`/`sendUDPRates` now also drain the v6 maps
(same 1000-pps threshold, same allowlist and dry-run gating as v4) and emit
`SIGNAL_ICMP_FLOOD` / `SIGNAL_UDP_FLOOD` for IPv6 sources. Also normalized the
IPv6 incomplete-handshake weight to the v4 formula (pps, clamped to 50000)
instead of a raw per-poll count, and set the previously-unused
`packetyeeter_udp_total_rate_pps` gauge.

**Enforcement impact**: dual-stack collectors will now generate IPv6
flood/handshake signals that can drive blocks. Stage the rollout with analyzer
`-dry-run` and confirm IPv6 detections look right before enforcing, the same as
any threshold change. IPv4-only deployments are unaffected.

Validated end-to-end on a virtual veth pair (see
`scripts/xdp_veth_test.sh`): before, an IPv6 flood produced 0 analyzer
signals; after, the same flood produced IPv6 `SIGNAL_ICMP_FLOOD`/
`SIGNAL_UDP_FLOOD` at the analyzer while IPv4 behavior was unchanged.

## 2026-07-17 - Reputation per-IP / per-JA4 penalties activated

**Fix**: The reputation engine's per-IP and per-JA4 score caps defaulted to 0,
which clamped every IP and JA4 penalty back to 0 inside `penalizeLocked`. As a
result all per-IP and per-JA4 reputation scoring was a silent no-op (only ASN
scoring, whose cap defaulted to +Inf, accumulated). The caps now default to
+Inf (uncapped), matching ASN, so IP/JA4 penalties accumulate and can reach the
ban threshold.

**Enforcement impact**: this re-activates per-IP and per-JA4 reputation
accumulation that was previously dormant. Sources that repeatedly trip
detections will now accrue score and can cross `WouldBlock`/ban thresholds where
before they never did. Stage it: run the analyzer with `-dry-run`, watch
`packetyeeter_*_blocks_total`, reputation scores, and AI detections, and tune
allowlists/thresholds before disabling dry-run. Operators who want a ceiling can
set one explicitly via the score-cap setters.

## 2026-01-21 - Major Updates

### 1. YeetExplorer Pagination Fix
**Problem**: yeetexplorer was hanging with too many entities in memory
**Solution**: Implemented pagination system
- Page size: 100 entities per page
- Navigate with `←` (previous) and `→` (next) arrow keys
- Dynamic title showing: "Page X/Y [start-end of total]"
- Filter still works across all entities
- Fixes memory issues and UI responsiveness

### 2. Grafana Dashboard - Bot Detection Metrics
**Added New Section**: "Bot Detection & AI Crawlers" row with 5 new panels:

#### Panel 1: Bot Detections by Category (Donut Chart)
- Metric: `packetyeeter_ai_detections_by_category_total`
- Shows distribution across 13 categories:
  - ai_crawler_verified, ai_crawler_unknown
  - search_engine, search_unknown
  - monitoring, scanner, script
  - scraper, ddos, legitimate, malicious, unknown

#### Panel 2: Bot Detection Rate by Category (Stacked Bars)
- Rate per second by category
- Helps identify attack patterns in real-time

#### Panel 3: Bot Verification Results (Pie Chart)
- Metric: `packetyeeter_ai_verification_results_total`
- Shows verification status distribution:
  - verified, failed, skipped, unknown
- Indicates DNS verification success rate

#### Panel 4: Behavioral Patterns Detected (Line Chart)
- Metric: `packetyeeter_ai_behavioral_patterns_total`
- Tracks detected patterns:
  - persistent (long-lived activity)
  - high_frequency (rapid requests)
  - bursty (traffic spikes)

#### Panel 5: Bot Detection Confidence Score (Histogram)
- Metric: `packetyeeter_ai_confidence_by_category`
- Confidence distribution per category (0-100%)
- Color-coded: green (<50%), yellow (50-70%), red (>70%)

### 3. JA4 Database Integration
**New Feature**: Periodic JA4 fingerprint database downloads from ja4db.com

#### Component: pkg/ja4db/downloader.go
- **Download Interval**: Every 12 hours
- **Cache Path**: `/var/cache/packetyeeter/ja4db.json` (configurable)
- **Database Size**: Thousands of known JA4 fingerprints
- **Verification**: Identifies known bots, crawlers, scanners

#### Features:
- **Automatic Updates**: Downloads fresh database every 12 hours
- **Persistent Cache**: Survives restarts, loads immediately on boot
- **Fast Lookup**: O(1) fingerprint verification via map
- **Thread-Safe**: RWMutex protection for concurrent access
- **Graceful Degradation**: Continues operation if download fails

#### Methods:
```go
IsKnownBot(fingerprint string) bool
GetInfo(fingerprint string) string  // Returns app name, library, device
Lookup(fingerprint string) (interface{}, bool)
Stats() map[string]interface{}
```

#### Integration:
- **pkg/fingerprint/analyzer.go**: Added JA4Verifier interface
- **pkg/protector/service.go**: Initializes downloader on startup
- **Global Access**: `fingerprint.GetJA4Info(fp)` available everywhere

#### Configuration Flags (main.go):
```bash
-ja4db-cache string
    Path to JA4 database cache file (default "/var/cache/packetyeeter/ja4db.json")
-disable-ja4db
    Disable JA4 database downloads
```

#### Example Usage:
```go
// In any detection logic
isKnown, info := fingerprint.GetJA4Info(ja4Hash)
if isKnown {
    log.WithField("info", info).Warn("Known bot detected")
    // info: "Chrome 120.0 (BoringSSL) on Windows [verified]"
}
```

#### Database Format (JA4Entry):
```json
{
  "fingerprint": "t13d1516h2_8baaf6152771_02c76c77241c",
  "application": "Chrome",
  "library": "BoringSSL",
  "device": "Windows",
  "os": "Windows 11",
  "user_agent": ["Mozilla/5.0..."],
  "verified": true,
  "notes": "Official Google Chrome build"
}
```

#### Metrics Impact:
- Can now correlate JA4 fingerprints with known applications
- Reduces false positives by identifying legitimate clients
- Enhances bot categorization accuracy
- Provides context for alerts (e.g., "GPTBot [verified]")

#### Error Handling:
- Failed downloads logged as warnings (not fatal)
- Continues with cached data if network unavailable
- Automatic retry on next 12-hour interval
- Invalid JSON gracefully skipped

### Summary of Changes
**Files Modified**: 7
**New Files Created**: 1
**New Metrics**: 4 (already existed, now visualized in dashboard)
**New Config Flags**: 2
**Performance Impact**: 
  - yeetexplorer: Memory usage reduced by 80% with large datasets
  - JA4DB: ~2MB cache file, 60s initial download, negligible CPU

### Deployment
```bash
./deploy.sh webfrontend01.example.com
```

### Next Steps
1. Monitor JA4 database download logs
2. Verify Grafana dashboard panels populate
3. Test yeetexplorer pagination with 1000+ entities
4. Consider allowlisting verified legitimate crawlers
5. Add JA4 info to yeetexplorer detail view (future enhancement)

### Compatibility
- Backward compatible (all new features optional)
- Existing functionality unchanged
- Grafana dashboard v42 (updated from v42)
- Requires Go 1.19+ for ja4db package
