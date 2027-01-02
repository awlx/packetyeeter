# PacketYeeter

PacketYeeter is a DDoS protection and traffic filtering system written in Go. It uses Linux XDP and TC eBPF programs to inspect packets and enforce blocks. The collector runs on each protected host. The analyzer runs in userspace and coordinates detection across collectors.

## Features

- Kernel packet filtering. XDP drops blocked sources, applies CIDR policy, rate-limits ICMP and UDP, and rejects invalid TCP flags.
- Scrub mode. XDP drops attack traffic and forwards clean packets from the outside interface to `-inside-if`. See [scrub mode](docs/operations.md#scrub-mode).
- Handshake and latency signals. TC tracks TCP handshakes and latency. The collector sends these signals to the analyzer.
- Analyzer decisions. The analyzer runs reputation scoring, bot and crawler checks, JA4 lookups, GeoIP and ASN enrichment, threat intelligence, and optional ML inference.
- HAProxy integration. SPOE sends HTTP context and JA4 fingerprints to the collector.
- Sustained-download detection. Optional volume and breadth analysis uses SPOE request data and TC egress byte counters.
- Dry-run controls. The analyzer and collector dry-run flags are independent.
- Observability. Prometheus metrics, JSON logs, an inspector, and Grafana dashboards are available.

## Detection and enforcement

- Incomplete handshakes. TC tracks pending handshakes. A matching ACK clears an entry. The collector reports entries that remain incomplete after `-handshake-timeout`, which defaults to `3s`. Aggregate reports provide detection evidence. They do not provide per-connection timing, baseline, clock-skew, or entropy training. The analyzer applies `-ddos-min-incomplete` and returns a block decision over gRPC.
- SYN cookies. Host mode passes legitimate traffic to the kernel TCP stack. It uses the kernel's `net.ipv4.tcp_syncookies` setting. The collector warns at startup if this setting is disabled. Host mode does not implement a separate XDP SYN cookie challenge. Scrub mode can issue its own challenges with `-scrub-syn-cookies`.
- TCP flags. XDP rejects SYN-FIN, Xmas Tree, and NULL scan flag combinations. Each detection sends a `SIGNAL_BAD_FLAGS` signal to the analyzer. Repeat offenders can receive reputation penalties.
- Allowlists and policy. IPv4 and IPv6 CIDRs can bypass filtering with `-allowlist`. These CIDRs are stored in `allowlist_v4` and `allowlist_v6`. TC still tracks handshake and latency state for allowlisted traffic, but it does not block that traffic. The `-policy` flag can force `block` or `monitor` for a CIDR. Policy rules are stored in `policy_v4` and `policy_v6` and are set at startup. Scrub mode runtime `DROP` rules still apply to allowlisted sources.
- Rate limits. XDP enforces ICMP and UDP rate limits.
- Incident logging. Kernel drops emit perf events with the source, kernel timestamp, and reason. The collector logs the first incident and a summary for each reason in a 10-second interval. It increments `packetyeeter_kernel_incidents_total{reason=...}`. Reasons include `blocked_ip`, `policy_block`, `icmp_rate`, `udp_rate`, `udp_frag`, `bad_flags`, `malformed`, and `rule_match`.
- Reputation. The analyzer scores IPs, JA4 fingerprints, and ASNs. Scores start at zero. The default signal weight is `5.0`. Incomplete-handshake signals have a weight cap of `20`. The ASN weight is `0.1` to `0.25` times the signal weight. The JA4H weight is `0.6` times the signal weight. Scores decay by a factor of `0.95` every 30 minutes. The default block threshold is `75.0`, set by `-reputation-threshold`. The `packetyeeter_reputation_score` gauge tracks current scores.
- JA4 and latency. HAProxy SPOE provides JA4H and JA4T data. eBPF provides handshake latency data. The analyzer uses adaptive per-ASN baselines and heuristics. Proxy lag is client request time minus network RTT.
- GeoIP and ASN. Optional MaxMind databases add ASN, organization, and country context. The `-geoip-country` flag enables country-level enrichment.
- Sustained downloads. The analyzer can detect volume and breadth over a sliding window. The volume path uses request count, distinct resources, sections, and bytes. The shape path uses request count, distinct resources, and sections without a byte floor. Hostnames and paths are hashed to 64-bit values. Verified crawlers get higher request and byte floors. Resource and section floors do not change. `-sustained-enabled` enables measurement. `-sustained-enforce` enables blocks. Collector `-egress-accounting` supplies byte counts for the volume path. `-sustained-hold-seconds` sets the enforcement hold. `-sustained-max-hold-seconds` sets a hard ceiling. `GET /api/sustained` shows thresholds and margins.
- Dry-run and enforcement stop. Analyzer `-dry-run` suppresses block commands. Collector `-dry-run` suppresses its own kernel drops. `POST /api/enforcement/stop` suppresses enforcing commands without stopping detection or metrics. Unblock and allowlist commands remain allowed. `GET /api/enforcement` reports the current state. The stop state is not persisted. A restart returns to the deployed configuration.

## Project docs

- [`CONTRIBUTING.md`](CONTRIBUTING.md): Build, test, and pull request workflow.
- [`SECURITY.md`](SECURITY.md): Private vulnerability reporting guidance.
- [`docs/operations.md`](docs/operations.md): Deployment, listener exposure, systemd, and rollout guidance.
- [`docs/troubleshooting.md`](docs/troubleshooting.md): Common eBPF, build, and runtime issues.
- [`docs/compatibility.md`](docs/compatibility.md): Stable compatibility surface and compatibility checks.

## Architecture

PacketYeeter uses two daemons. The collector runs on each protected host and requires root or BPF capabilities. The analyzer runs in userspace and can run on a separate host.

### Packet path

```mermaid
flowchart LR
    Client[Client] -->|Packets| XDP[XDP eBPF]
    XDP -->|Pass| TC[TC ingress]
    TC -->|Pass| Stack[Linux network stack]
    XDP -->|Drop| Block[Blocked packet]
    XDP -->|Events| Collector[Collector]
    TC -->|Handshake and latency events| Collector
    Collector -->|Signals over gRPC| Analyzer[Analyzer]
    Analyzer -->|Commands over gRPC| Collector
    Collector -->|Block, allowlist, and rule maps| XDP
```

In scrub mode, XDP forwards clean traffic to `-inside-if`. Replies use the normal network path. See [scrub mode](docs/operations.md#scrub-mode).

### Userspace and kernel control flow

```mermaid
sequenceDiagram
    participant C as Collector
    participant K as Kernel eBPF maps
    participant A as Analyzer
    C->>K: Load XDP and TC programs
    C->>K: Configure maps
    C->>A: Open StreamSignals
    C->>K: Poll maps and read perf events
    C->>A: Send signals
    A->>A: Score signals and run detectors
    A->>C: Send commands
    C->>K: Update block, allowlist, and rule maps
```

### HAProxy and observability

```mermaid
flowchart LR
    H[HAProxy] -->|Lua JA4 and HTTP context| S[SPOE messages]
    S -->|SPOE agent :9876| C[Collector]
    C -->|Signals over gRPC| A[Analyzer]
    C -->|:2112 /metrics| P[Prometheus]
    A -->|:9091 /metrics| P
    A -->|:9092 inspector| I[Inspector]
    P --> G[Grafana]
    A -->|Structured logs| L[Log pipeline]
```

The collector also terminates the HAProxy Peer protocol. The [HAProxy example](examples/haproxy.cfg) and [SPOE configuration](examples/packetyeeter.spoe.conf) show the Lua and SPOE setup.

The `AnalyzerService` contract in `api/proto/v1/packetyeeter.proto` provides a bidirectional `StreamSignals` channel. Collectors send `Signal` messages. The analyzer sends `Command` messages. The service also provides RPCs for JA4H and JA4T lookups, bot and crawler verification, threat intelligence, and reputation.

### Binaries

| Binary | Location | Purpose |
| :--- | :--- | :--- |
| `packetyeeter-collector` | `cmd/collector` | Loads eBPF programs, enforces blocks, handles HAProxy Peer and SPOE, and connects to the analyzer over gRPC. Root is required. |
| `packetyeeter-analyzer` | `cmd/analyzer` | Runs reputation, AI/ML, and threat intelligence services over gRPC. No privileges are required. |
| `yeetctl` | `cmd/yeetctl` | Inspects collector state over a UNIX socket. Checks analyzer state, pushes rules, and watches decisions over gRPC. |
| `yeetexplorer` | `cmd/yeetexplorer` | Interactive terminal dashboard for live inspection. |
| `labeler` | `cmd/labeler` | Offline tool for labeling captured sessions for ML training. |

## Prerequisites

- Collector OS: Linux. Kernel 5.4 or newer is recommended. Scrub mode requires Linux 5.15 or newer. The analyzer runs in userspace Go.
- Collector build dependencies: `clang`, `llvm`, `libbpf-dev`, and Linux headers that match the current kernel.
- Go: 1.27.5 or newer.
- Protobuf tools, only to regenerate: `buf`, `protoc-gen-go`, and `protoc-gen-go-grpc`. Run `make install-buf` to install `buf`.

## Installation

### Clone and install dependencies

```bash
git clone https://github.com/awlx/packetyeeter.git
cd packetyeeter
make deps
```

### Build

```bash
make
make collector
make analyzer
make yeetctl
```

The collector embeds `pkg/collector/ebpf/c/protector.bpf.o` with `//go:embed`. Compile this object before you build the collector.

```bash
clang -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu \
    -c pkg/collector/ebpf/c/protector.bpf.c \
    -o pkg/collector/ebpf/c/protector.bpf.o
go build -o packetyeeter-collector ./cmd/collector
```

`make test` and `go test ./...` require the compiled `protector.bpf.o`. Run the `clang` step or `deploy.sh` first.

### Test targets

- `make portable-test` runs unit and integration tests that do not require Linux or eBPF. It runs on any OS.
- `make e2e-test` starts a real `haproxy` binary from `PATH`. It tests the collector HAProxy peer listener and SPOE agent. It requires `haproxy` but not kernel or eBPF support.
- `make bpf-stack-test` checks whether the compiled XDP programs fit the 512-byte stack limit on Linux 6.8 and older. It requires the eBPF object but not root.
- `make e2e-scrub-kernel-test` runs `xdp_scrub` on generated packets. It tests rules, SYN cookies, rate limits, and sampling. It requires Linux 6.0 or newer and root.
- `make scrub-regress` compares `xdp_scrub` verdicts and speed with a base commit. The default base is `origin/main`. It requires Linux, root, and `iproute2`. See [the regression check](docs/scrub-throughput.md#regression-check).
- `make e2e-ebpf-test` loads the real eBPF and XDP programs on a scratch interface. It tests analyzer block commands and crafted packets. It requires Linux, root, and the compiled BPF object from `make bpf`.

### Deploy remotely

```bash
# Usage: ./deploy.sh <host> [collector|analyzer|both] [options]

# Deploy both daemons and install systemd services
./deploy.sh webfrontend01.example.com both -i ens192 --install-service

# Deploy only the collector with a remote analyzer
./deploy.sh webfrontend01.example.com collector -i eth0 --analyzer-addr 10.0.0.5:9090

# Deploy only the analyzer
./deploy.sh analyzer.example.com analyzer --listen-addr 0.0.0.0:9090

# Install build dependencies on a new host
./deploy.sh webfrontend01.example.com both --install-deps --install-service
```

Options include `--install-deps`, `--install-service`, `--regen-proto`, `-i/--interface`, `--analyzer-addr`, `--listen-addr`, and `--metrics-addr`.

### Release artifacts

CI builds release artifacts for pushes to `main` and for `vX.Y.Z` tags.

- Standalone binaries and `SHA256SUMS` are available for the collector and analyzer on linux/amd64. The `yeetctl`, `yeetexplorer`, and `labeler` binaries are available on linux/amd64 and linux/arm64. Tagged releases use [GitHub Releases](https://github.com/awlx/packetyeeter/releases). Builds on `main` are available as CI artifacts.
- `.deb` packages are built with [nfpm](https://nfpm.goreleaser.com/) from `packaging/nfpm/{collector,analyzer}.yaml`. Packages install binaries under `/opt/packetyeeter/{collector,analyzer}/`, systemd units under `/etc/systemd/system/`, and configuration under `/etc/default/`. Installing a package does not enable or start the service. Review the configuration, then run `sudo systemctl enable --now packetyeeter-<collector|analyzer>`. Build packages locally with `make install-nfpm packages`.
- Docker images are available at `ghcr.io/awlx/packetyeeter-analyzer` and `ghcr.io/awlx/packetyeeter-collector`. Builds on `main` use `main` and commit SHA tags. Version tags use `<tag>`, `latest`, and commit SHA tags. Current images use Debian 13. The `v0.2.0` images use Debian 12. Build locally with `docker build --target analyzer .` or `docker build --target collector .`.

The collector image needs the capabilities from the systemd unit: `NET_ADMIN`, `BPF`, `PERFMON`, `NET_RAW`, `SYS_ADMIN`, and unlimited memlock. It cannot run as an unprivileged container.

The collector and analyzer artifacts target linux/amd64. The collector eBPF object is compiled for the host architecture. The analyzer uses onnxruntime through cgo. Cross-compilation requires a matching toolchain.

## Usage

Start the analyzer first. It does not require root. Start the collector on each protected host and set `-analyzer-addr` to the analyzer gRPC address.

For a new deployment, start both daemons with `-dry-run`. The analyzer flag suppresses BLOCK commands. The collector flag suppresses its own kernel drops. Review logs and metrics. Tune thresholds and allowlists. Then enable enforcement gradually.

```bash
# Analyzer listens for collectors on :9090 and metrics on :9091
./packetyeeter-analyzer -listen-addr 0.0.0.0:9090 -metrics-addr :9091 \
    -geoip-asn /var/lib/GeoIP/GeoLite2-ASN.mmdb

# Collector requires root to load eBPF
sudo ./packetyeeter-collector -i eth0 -analyzer-addr 127.0.0.1:9090
```

### Collector flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-i` | `eth0` | Network interface to attach eBPF programs to. In scrub mode, the outside port. |
| `-mode` | `host` | `host` protects this host (XDP + TC). `scrub` forwards clean traffic from `-i` to `-inside-if`; see [scrub mode](docs/operations.md#scrub-mode). |
| `-inside-if` | `""` | Scrub mode: inside port clean traffic is forwarded to. Required in scrub mode; rejected in host mode. |
| `-xdp-mode` | `auto` | XDP attach mode: `auto` (kernel default; in scrub mode native, failing unless `-allow-generic`), `native`, or `generic`. |
| `-allow-generic` | `false` | Scrub mode: allow generic XDP. Labs only; far slower than native. Rejected in host mode. |
| `-readyz-analyzer-grace` | `0` | Scrub mode: `0` leaves the analyzer out of readiness; a lost stream only marks the node degraded (`/readyz` body, `packetyeeter_scrub_analyzer_stream_up`). Above 0, `/readyz` needs the stream (not ready until the first rule set arrives from the analyzer) and stays ready this long after it breaks. Forwarding never depends on the analyzer. |
| `-readyz-drain` | `5s` | Scrub mode: how long `/readyz` reports not ready on shutdown before XDP detaches. The control plane keeps running meanwhile. |
| `-handshake-timeout` | `3s` | How long a SYN may go without the client's ACK before it is reported to the analyzer as an incomplete handshake. Applies in both modes. |
| `-scrub-slow-path-pps` | `100000` | Scrub mode: max packets/s handed to the kernel slow path across all CPUs; excess is dropped (counted in monitor mode). `0` = unlimited. |
| `-fingerprint-interval` | `10s` | Scrub mode: how often per-destination traffic fingerprints and [rule counters](docs/operations.md#rule-counters) are sent to the analyzer. `0` turns fingerprinting off, including its per-packet XDP work; rule counters are then sent every 10 s. |
| `-fingerprint-top` | `32` | Scrub mode: fingerprint buckets sent per destination and interval, busiest first (for at most 256 destinations). |
| `-scrub-syn-cookies` | `off` | Scrub mode: answer SYNs from unverified sources with a SYN cookie instead of forwarding them; `auto` only for destinations over `-scrub-syn-cookie-syn-pps`, `on` for all. Linux 6.0+. Without it the analyzer blocks no address on scrub evidence. See [SYN cookies](docs/operations.md#syn-cookies). |
| `-scrub-syn-cookie-style` | `oos` | Scrub mode: `oos` (out-of-sequence SYN-ACK; the client's RST verifies it and its SYN retransmission passes) or `reset` (valid SYN-ACK; the client's ACK verifies it, the node resets that first connection). |
| `-scrub-syn-cookie-syn-pps` | `10000` | Scrub mode: SYNs per second to one destination, across all CPUs, that start challenges in `auto` (held 30 s). |
| `-scrub-syn-cookie-total-syn-pps` | `0` | Scrub mode: SYNs per second to all destinations together, without those already over `-scrub-syn-cookie-syn-pps`, that start challenges for all of them in `auto` (held 30 s). For floods spread over many destinations. `0` = off. |
| `-scrub-syn-cookie-max-pps` | `0` | Scrub mode: max challenges sent per second across all CPUs; unverified SYNs over it are dropped unanswered and counted as `suppressed`. `0` = unlimited. |
| `-scrub-syn-cookie-ttl` | `10m` | Scrub mode: how long a source that answered a challenge stays verified. |
| `-scrub-connections` | `0` | Scrub mode: TCP connections remembered per address family, so that `DROP_UNESTABLISHED` rules can drop packets of no known connection (ACK floods), e.g. `262144` (about 82 MiB). `0` = off. See [connection tracking](docs/operations.md#connection-tracking). |
| `-scrub-connection-flood-pps` | `4000000` | Scrub mode, with `-scrub-connections`: the largest flood in packets/s during which connections that were already open are still learned (8 bytes per packet, rounded up to a power of two). |
| `-scrub-connection-count-sample` | `1` | Scrub mode, with `-scrub-connections`: judge only one in N packets where the `UNESTABLISHED` rules only count, which makes counting a large ACK flood cheaper, and scale the counts up. A power of two up to 1024. `1` = all. See [cost of counting](docs/operations.md#cost-of-counting). |
| `-scrub-handshake-lru` | `auto` | Scrub mode: LRU lists of the handshake maps. `auto` uses per-CPU lists sized for the online CPUs, or one common list when that would need over 1M entries per family; `percpu` or `common` force one. See [scrub handshakes](docs/operations.md#scrub-mode). |
| `-scrub-handshake-sample` | `1` | Scrub mode: track one in this many TCP handshakes (a power of two up to 1024) and scale the incomplete-handshake reports up. `1` = all. Cheaper under SYN floods, but slow sources go unnoticed; see [sampling](docs/operations.md#sampling). |
| `-fingerprint-sample` | `1` | Scrub mode: count one in this many packets (a power of two up to 1024) in the fingerprints and scale the counts up. `1` = all. |
| `-fingerprint-drop-sample` | `1` | Scrub mode: like `-fingerprint-sample`, for dropped packets; the higher of the two applies to them. `1` = as `-fingerprint-sample`. |
| `-fingerprint-exact-totals` | `false` | Scrub mode: once a flood fills the fingerprint map, count further packets with less detail instead of estimating the totals per destination. Floods from random sources and ports cost more. Upgrade the analyzer first; see [fingerprints](docs/operations.md#fingerprints). |
| `-scrub-handshake-min-syns` | `0` | Scrub mode: track only one in 16 handshakes of sources that send at most this many SYNs per second (up to 1000), which keeps SYN floods from random sources out of the handshake maps. `0` = track all. Try `24` if SYN floods overload the CPUs; slow attackers are then blocked later or not at all, see [sampling](docs/operations.md#sampling). |
| `-scrub-route-cache` | `false` | Scrub mode: reuse a destination's route and neighbour for up to 67 ms instead of looking them up for every packet. Not for nodes with source-based routing or several stateful next hops; see [route cache](docs/operations.md#route-cache). |
| `-scrub-hw-predrop` | `false` | Scrub mode: also drop the packets of simple `DROP` rules in the network card, before they cost CPU time. `mlx5_core` cards only, needs `ethtool -K <outside> hw-tc-offload on`; not in `-dry-run`. See [drops in the network card](docs/operations.md#drops-in-the-network-card). |
| `-scrub-hw-predrop-min-pps` | `0` | Scrub mode, with `-scrub-hw-predrop`: only move rules into the network card that drop at least this many packets/s, so that smaller attacks keep their senders in the fingerprints. `0` = every rule that the card can match exactly, at once. |
| `-analyzer-addr` | `127.0.0.1:9090` | Analyzer gRPC address to connect to. |
| `-analyzer-tls-ca` | `""` | PEM CA bundle that verifies the analyzer's certificate. Enables TLS to the analyzer; unset = plaintext. See [TLS and mTLS](docs/operations.md#tls-and-mtls). |
| `-analyzer-tls-cert` | `""` | PEM client certificate for mTLS. Requires `-analyzer-tls-key` and `-analyzer-tls-ca`. |
| `-analyzer-tls-key` | `""` | PEM private key for `-analyzer-tls-cert`. |
| `-analyzer-tls-server-name` | `""` | Name to verify in the analyzer's certificate. Default: the host part of `-analyzer-addr`. Requires `-analyzer-tls-ca`. |
| `-metrics-addr` | `:2112` | Prometheus metrics HTTP listen address. |
| `-spoe-port` | `9876` | HAProxy SPOE agent port. |
| `-socket` | `/var/run/packetyeeter-collector.sock` | UNIX socket for `yeetctl`. |
| `-geoip-asn` | `""` | Path to `GeoLite2-ASN.mmdb` for ASN enrichment. |
| `-allowlist` | `""` | Comma-separated CIDRs to bypass filtering (IPv4/IPv6), at most 1024 per family. Runtime `DROP` rules in scrub mode still apply. The collector refuses to start if they do not fit. |
| `-policy` | `""` | Comma-separated per-CIDR policy overrides as `CIDR=action` (`block` or `monitor`), e.g. `203.0.113.0/24=block,198.51.100.0/24=monitor`; at most 1024 per family. The collector refuses to start if they do not fit. |
| `-block-duration` | `5m` | Default duration to keep an IP blocked. `0` or a negative value keeps each block until an unblock command removes it. |
| `-poll-interval` | `1s` | How often to poll the eBPF maps. |
| `-signal-queue-size` | `10000` | Signal queue size from the collector to the analyzer. |
| `-egress-accounting` | `false` | Enable per-client eBPF TC egress byte counters. The analyzer needs these counters for the sustained-download volume path. This flag is off by default because it adds two per-client maps and a counter update per egress packet. |
| `-egress-min-bytes` | `1048576` | Minimum bytes accumulated in one poll interval before a client is reported to the analyzer. Keeps ordinary browsing out of the signal stream. |
| `-udp-frag-mode` | `rate` | Fragmented UDP / IPv6 Fragment policy: `rate` (default) rate-limits instead of hard-dropping solely for fragmentation; `drop` restores the legacy unconditional drop. See [Fragments](docs/operations.md#fragments). |
| `-dry-run` | `false` | Monitor mode: the collector's own kernel-space detections (bad flags, SYN-flood blocklist, ICMP/UDP rate limits) log/count but never drop traffic. Independent of the analyzer's `-dry-run`, which only suppresses BLOCK commands sent back over gRPC. |
| `-v` | `false` | Verbose logging. |

### Analyzer flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-listen-addr` | `0.0.0.0:9090` | gRPC listen address for collectors. Plaintext and unauthenticated; on Linux `[::]` binds IPv4 and IPv6 together, so the packaged default file's `[::]:9090` also accepts IPv4 connections. Firewall both address families (see docs/operations.md listener table). |
| `-tls-cert` | `""` | PEM certificate for the gRPC listener. Enables TLS; requires `-tls-key`. Unset = plaintext. See [TLS and mTLS](docs/operations.md#tls-and-mtls). |
| `-tls-key` | `""` | PEM private key for `-tls-cert`. |
| `-tls-client-ca` | `""` | PEM CA bundle. When set, every gRPC client must present a certificate signed by it (mTLS). Requires `-tls-cert`. |
| `-control-client-names` | `""` | Comma-separated client certificate DNS SANs or CommonNames allowed to call the control-plane RPCs (`PushRules`, `UpdateRules`, `ListRules`, `UpdateScrubSettings`, `GetScrubSettings`, `WatchDecisions`). Requires `-tls-client-ca`. Required by `-enable-rule-api`. Empty = any client that can connect may call `WatchDecisions`. |
| `-scrub-client-names` | `""` | Comma-separated client certificate DNS SANs or CommonNames of scrub collectors whose blocks are sent to every other listed scrub collector. Requires `-tls-client-ca`. Empty = no cross-node fan-out, and rules and filter settings go to every client that announces scrub mode. When set, only listed scrub collectors get rules and filter settings. Listed scrub collectors get rate-limit and reputation blocks only when evidence from listed scrub collectors alone crosses the threshold, and then all of them get it; their signals are analyzed in full whatever the shared state says. Other collectors feed shared per-source state and are blocked on it themselves, but cannot get a source blocked on, exempted from analysis on, or spared a reputation block on a listed scrub collector through it. AI/`Broadcast` blocks reach every collector unless `-scrub-broadcast-requires-trusted-evidence` is set. See [scrub mode](docs/operations.md#scrub-mode). |
| `-auto-tune` | `off` | Push `TUNE` rules for flooded addresses to the scrub collectors by itself: `off`; `log` = only log the rule; `record` = record less about the flood; `full` = also challenge SYNs with SYN cookies. `record` and `full` require `-scrub-client-names`. See [Automatic `TUNE` rules](docs/operations.md#automatic-tune-rules). |
| `-auto-tune-syn-pps` | `100000` | With `-auto-tune`: SYNs per second to one address, over all scrub collectors, that count as a SYN flood. `0` = ignore SYNs. |
| `-auto-tune-drop-pps` | `100000` | With `-auto-tune`: dropped packets per second to one address, over all scrub collectors, that count as a flood. `0` = ignore drops. |
| `-scrub-broadcast-requires-trusted-evidence` | `false` | Requires `-scrub-client-names`. Send AI and sustained-download (`Broadcast`) blocks to listed scrub collectors only for sources one of them reported in the last 10 minutes and that answered its SYN cookie. Off by default because scrub collectors report few L7/AI or sustained-download sources, so this keeps most such blocks off the scrub layer. |
| `-grpc-max-connection-age` | `1h` | Close gRPC connections after this long (±10%), so collectors and controllers re-handshake against the current certificates and CA bundle. `0` = never. |
| `-grpc-max-connection-age-grace` | `30s` | How long open streams may continue after `-grpc-max-connection-age` before the connection is cut. |
| `-metrics-addr` | `:9091` | Prometheus metrics HTTP listen address. |
| `-inspect-addr` | `127.0.0.1:9092` | Read-only HTTP inspector UI address. |
| `-inspect-trusted-hosts` | `""` | Comma-separated extra Host/Origin hostnames the inspector trusts for state-mutating requests, in addition to loopback (e.g. a reverse-proxy hostname). Read-only GETs are never gated. |
| `-geoip-asn` | `""` | Path to `GeoLite2-ASN.mmdb` for ASN enrichment. |
| `-geoip-country` | `""` | Path to `GeoLite2-Country.mmdb` or `GeoLite2-City.mmdb` (optional). Enables country-level enrichment and the Inspector's "Threats by Country" panel; without it, country fields report "unknown". |
| `-reputation-threshold` | `75.0` | Reputation score at which an entity is treated as a bad actor. |
| `-reputation-max-entries` | `500000` | Max tracked reputation entries. |
| `-reputation-max-age` | `24h` | Max age before a reputation entry is evicted. |
| `-reputation-asn-max-hosts` | `5000` | Max tracked hosts per ASN. |
| `-reputation-ip-score-cap` | `200` | Max accumulated IP reputation score. `0` = uncapped. |
| `-reputation-ja4-score-cap` | `200` | Max accumulated JA4 reputation score. `0` = uncapped. |
| `-reputation-asn-score-cap` | `500` | Max accumulated ASN reputation score. `0` = uncapped. |
| `-ai-confidence-threshold` | `0.7` | Minimum AI confidence in `(0,1]` to flag a bot/scraper. Also the bar the ML model must clear to confirm a reputation-threshold block when `-ml-model` is set. |
| `-ai-workers` | `16` | AI detection worker pool size. |
| `-ai-queue-size` | `10000` | AI detection queue size. |
| `-max-collectors` | `1024` | Maximum concurrent collector streams. Bounds fan-out and goroutines on the signal plane, which is unauthenticated unless `-tls-client-ca` is set. |
| `-enable-rule-api` | `false` | Let clients push, list and edit runtime rules and built-in filter settings of the scrub collectors over gRPC. Requires mTLS (`-tls-client-ca`) and `-control-client-names`; without them the analyzer does not start. See [runtime rules](docs/operations.md#runtime-rules), [built-in filter settings](docs/operations.md#built-in-filter-settings) and [TLS and mTLS](docs/operations.md#tls-and-mtls). |
| `-insecure-rule-api` | `false` | Lab use only. With `-enable-rule-api`: serve all rule and filter settings calls, `PushRules` included, without `-control-client-names`, to every client that can connect. |
| `-rule-state-dir` | `""` | With `-enable-rule-api`: directory to persist rules (`scrub-rules.json`) and filter settings (`scrub-settings.json`) in, so a restarted analyzer resends them instead of clearing them on the collectors. Empty disables. |
| `-ml-model` | `""` | Optional path to an ONNX ML model. When set, reputation-threshold blocks must additionally be confirmed by the model at `-ai-confidence-threshold`. When unset, no ML gate is applied to blocking. A 116 or 126-feature model gives no verdict at this gate (no event history), so the gate vetoes each reputation-threshold block; see `docs/advanced_features.md`. |
| `-ddos-min-incomplete` | `400` | Min incomplete handshakes for a DDoS categorization. |
| `-ddos-min-pattern` | `800` | Min pattern matches for a DDoS categorization. |
| `-ddos-min-total` | `1500` | Min total events for a DDoS categorization. |
| `-ddos-require-highfreq` | `true` | Require high-frequency traffic for DDoS categorization. |
| `-disable-ddos-category` | `false` | Disable the DDoS categorization path. |
| `-enable-high-cardinality-metrics` | `false` | Emit per-IP, per-JA4H, and exact-ASN/org high-cardinality metrics. |
| `-enable-pprof` | `false` | Enable the pprof HTTP server. |
| `-pprof-addr` | `:6060` | pprof listen address. |
| `-sustained-enabled` | `false` | Enable sustained-download detection (measurement only; see `-sustained-enforce`). |
| `-sustained-enforce` | `false` | Turn sustained-download decisions into BLOCK commands. Deliberately separate from `-sustained-enabled` so a deployment can run detect-only for as long as tuning takes. |
| `-sustained-window-seconds` | `300` | Sliding window length. |
| `-sustained-evaluation-interval-seconds` | `10` | How often tracked clients are evaluated. |
| `-sustained-publish-interval-seconds` | `60` | Minimum gap between decisions for the same client. |
| `-sustained-min-requests` | `1000` | Minimum requests in the window (both paths). |
| `-sustained-min-bytes` | `5368709120` | Minimum egress bytes in the window. This limit applies only to the volume path. The shape path has no byte floor. The collector needs `-egress-accounting`. |
| `-sustained-min-resources` | `500` | Minimum distinct resources in the window (both paths). Not raised by reputation. |
| `-sustained-min-sections` | `100` | Minimum distinct sections (host + first path segment) in the window (both paths). Not raised by reputation. |
| `-sustained-max-resources-per-section-percent` | `120` | Shape-path ceiling on the resources-per-section ratio, as a percentage. Below it a client is spreading thinly across sections (enumeration); above it, concentrating (ordinary deep usage). |
| `-sustained-max-clients` | `20000` | Maximum clients tracked concurrently. A growing `packetyeeter_sustained_client_evictions_total` means detection is only being applied to an arbitrary subset. |
| `-sustained-max-resources-per-client` | `500` | Maximum distinct resources retained per client. `0` uses the resource minimum. |
| `-sustained-hold-seconds` | `600` | How long a selected client stays selected after it stops clearing thresholds, since blocking destroys the byte evidence. Negative disables the hold. |
| `-sustained-max-hold-seconds` | `1200` | Hard ceiling on the hold. This is the only bound on the cost of a false positive. |
| `-sustained-release-factor-percent` | `100` | Percentage of the thresholds a held client must stay above (on requests, resources and sections) to remain held. |
| `-sustained-reputation-factor` | `4` | Multiplier applied to the request and byte floors for verified good-reputation clients. Resource and section floors are unaffected. |
| `-dry-run` | `false` | Log detections but do not send BLOCK commands (Monitor Mode). Also suppresses sustained-download blocks. |
| `-enable-watch-api` | `false` | Serve the `WatchDecisions` stream (commands sent, campaign observations, scrub fingerprints, rule counters) for a controller on the gRPC listener. The listener is unauthenticated unless mTLS (`-tls-client-ca`) is configured; restrict `WatchDecisions` with `-control-client-names`. See [decision stream](docs/operations.md#decision-stream-for-controllers) and [TLS and mTLS](docs/operations.md#tls-and-mtls). |
| `-watch-max-subscribers` | `16` | Maximum concurrent `WatchDecisions` subscribers; more are refused with `RESOURCE_EXHAUSTED`. |
| `-watch-buffer-size` | `10000` | Per-subscriber decision buffer. When full, the oldest decision is dropped and counted. |
| `-v` | `false` | Verbose logging. |

> Threat intelligence uses the free Shodan InternetDB API. No API key is required.

## Observability and dashboards

PacketYeeter exposes Prometheus metrics and structured log fields.

### Metrics endpoints

- Collector: `http://<collector-host>:2112/metrics`
- Analyzer: `http://<analyzer-host>:9091/metrics`

All metrics use the `packetyeeter_` prefix. Key series include:

- `packetyeeter_tcp_blocks_total`, `packetyeeter_udp_blocks_total`, `packetyeeter_icmp_blocks_total`, and `packetyeeter_haproxy_blocks_total` for blocks by protocol or source.
- `packetyeeter_tcp_syn_flood_blocks_total` for SYN flood blocks.
- `packetyeeter_tcp_bad_flags_blocks_total` for invalid TCP flag blocks.
- `packetyeeter_kernel_incidents_total{reason}` for kernel incident records. Reasons include `blocked_ip`, `policy_block`, `icmp_rate`, `udp_rate`, `udp_frag`, and `bad_flags`.
- `packetyeeter_policy_blocked_packets_total{family}` and `packetyeeter_policy_blocked_bytes_total{family}` for packets and bytes that match a `-policy` block rule.
- `packetyeeter_udp_max_rate_pps` and `packetyeeter_icmp_max_rate_pps` for peak UDP and ICMP packet rates.
- `packetyeeter_ja4t_suspicious_total` for suspicious JA4T events.
- `packetyeeter_high_latency_handshakes_total`, `packetyeeter_high_latency_max_ms`, and `packetyeeter_latency_ewma_by_asn_ms` for JA4L latency signals.
- `packetyeeter_proxy_lag_max_ms`, `packetyeeter_proxy_lag_ewma_by_asn_ms`, and `packetyeeter_client_req_time_ms` for SPOE and proxy-lag signals.
- `packetyeeter_reputation_score` for current reputation scores.
- `packetyeeter_ai_signals_total` and `packetyeeter_ai_detections_total`, with `_by_asn`, `_by_ja4h`, `_by_ip`, and `_by_type` variants, for AI bot and scraper signals and detections.
- `packetyeeter_attack_campaign_detections_total`, `packetyeeter_active_attack_campaigns`, `packetyeeter_carpet_bombing_detections_total`, and `packetyeeter_campaign_baseline_*` for observe-only campaign and baseline signals.
- `packetyeeter_ml_*`, `packetyeeter_ja4db_*`, `packetyeeter_bot_verification_*`, `packetyeeter_threat_intel_*`, and `packetyeeter_rate_limit_*` for ML inference, JA4DB, bot verification, threat intelligence, and rate-limiter metrics.

See [`docs/observability.md`](docs/observability.md) for the full metric catalog and dashboard panel mappings.

### Inspector

The analyzer serves a web inspector at `http://127.0.0.1:9092` by default. The `-inspect-addr` flag changes this address. The inspector shows sessions, detections, and reputation. Keep it bound to loopback or behind trusted access controls.

### Grafana dashboards

Two dashboards use an InfluxDB data source. `grafana-dashboard.json` provides full detail. `grafana-dashboard.influx.json` provides a condensed overview. Import either dashboard and select your InfluxDB data source for `DS_INFLUXDB`.

The default dashboards exclude IPs. Panels that depend on `-enable-high-cardinality-metrics` stay empty until you set this flag. Keep per-IP breakdowns in a private dashboard.

See [`examples/prometheus-scrape.yml`](examples/prometheus-scrape.yml) for a minimal scrape configuration and [`examples/prometheus-alerts.yml`](examples/prometheus-alerts.yml) for example alerts.

### Logs

Example detection log:

```json
{"action":"WOULD BLOCK (Dry Run)","ip":"192.0.2.15","level":"warning","msg":"Rate Limit Exceeded","pps":5323,"reason":"rate_limit_exceeded","time":"..."}
```

See [`docs/observability.md`](docs/observability.md) for the logging schema and per-request throttling.

## Management commands (`yeetctl`)

`yeetctl` inspects collector state over a UNIX socket. The collector and `yeetctl` default to `/var/run/packetyeeter-collector.sock`. Use `-socket` on the collector or `-sock` on `yeetctl` to override this path.

```bash
SOCK=/var/run/packetyeeter-collector.sock

# List blocked IPs and their remaining TTL
sudo ./yeetctl -sock $SOCK list

# View reputation scores for entities with a score above zero
sudo ./yeetctl -sock $SOCK reputation

# Show AI detection summaries by IP, JA4H, and ASN
sudo ./yeetctl -sock $SOCK ai

# Show verified and unverified bot activity
sudo ./yeetctl -sock $SOCK bots
```

The collector reports blocked IPs directly from its eBPF maps. Reputation, AI, and bot summaries return empty collector-side state until the analyzer exposes state over the management API.

Run `yeetexplorer` for an interactive terminal view.

`yeetctl` also talks to the analyzer over gRPC. Place the collector `-analyzer-addr` and `-analyzer-tls-*` flags after the subcommand.

```bash
yeetctl health -analyzer-addr analyzer:9090           # Health and enforcement mode
yeetctl rules push -analyzer-addr analyzer:9090 -dry-run rules.json
yeetctl rules push -analyzer-addr analyzer:9090 rules.json
yeetctl rules list -analyzer-addr analyzer:9090       # Also: -counters for per-rule counts; rules upsert and rules remove
yeetctl settings get -analyzer-addr analyzer:9090     # Built-in filters and settings update
sudo yeetctl rules diff rules.json                    # Compare with the analyzer -rule-state-dir
yeetctl watch -analyzer-addr analyzer:9090 -json      # Stream decisions as NDJSON
```

See [the analyzer commands](docs/operations.md#analyzer-commands-in-yeetctl).

`yeetctl nic-check [-role outside|inside] <iface>` runs locally without the collector socket. It only reads state. It reports the NIC driver, firmware, XDP attach mode, driver XDP features, queues, IRQ affinity, rings, and offloads. It warns about settings that can make scrub mode slow or lossy. It also predicts `xdp_scrub` throughput for the driver. See [the hardware guide](docs/scrub-hardware.md).

## Run as a service

PacketYeeter includes two systemd units, one per daemon. `make install-services` copies them into place. You can also install them manually.

1. Install binaries.

   ```bash
   sudo mkdir -p /opt/packetyeeter/collector /opt/packetyeeter/analyzer
   sudo cp packetyeeter-collector /opt/packetyeeter/collector/
   sudo cp packetyeeter-analyzer /opt/packetyeeter/analyzer/
   ```

2. Install configuration and units.

   ```bash
   sudo cp packetyeeter-collector.default /etc/default/packetyeeter-collector
   sudo cp packetyeeter-analyzer.default /etc/default/packetyeeter-analyzer
   sudo cp packetyeeter-collector.service /etc/systemd/system/
   sudo cp packetyeeter-analyzer.service /etc/systemd/system/
   ```

3. Configure the services.

   Edit `/etc/default/packetyeeter-collector` for the interface, analyzer address, and allowlist. Edit `/etc/default/packetyeeter-analyzer` for the listen address and GeoIP path.

   The collector runs with `CAP_SYS_ADMIN/NET_ADMIN/BPF/PERFMON/NET_RAW` and `LimitMEMLOCK=infinity`. The analyzer uses `NoNewPrivileges`, `ProtectSystem=strict`, and `ReadWritePaths=/var/lib/packetyeeter`.

   Do not remove collector capabilities or add restrictive device or network hardening unless BPF load, XDP attach, TC attach, and map access pass on the target kernel.

4. Enable and start the services. Start the analyzer first. The collector `Wants` it.

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now packetyeeter-analyzer
   sudo systemctl enable --now packetyeeter-collector
   ```

5. View logs.

   ```bash
   journalctl -u packetyeeter-collector -f
   journalctl -u packetyeeter-analyzer -f
   ```

## Test scripts

The `scripts/` directory contains Python and Scapy utilities for detection tests and ML pipeline tooling.

- SYN flood: `python3 scripts/flood_test.py <TargetIP> --count 500`
- Bad flags: `python3 scripts/flag_test.py <TargetIP> --count 20`
- ML pipeline: `train_model.py`, `train_advanced_model.py`, `evaluate_model.py`, and `sessions_to_training.py`.

## License

PacketYeeter is licensed under GPL-2.0. This license is required for kernel BPF compatibility. See [`LICENSE`](LICENSE).

### Third-party algorithm licensing

PacketYeeter implements fingerprinting derived from the JA4+ suite: JA4H, JA4T, and JA4L. These algorithms originate from [FoxIO-LLC/ja4](https://github.com/FoxIO-LLC/ja4). They use the FoxIO License 1.1. This license is separate from the GPL-2.0 license for PacketYeeter code.

- The original JA4 TLS client algorithm is BSD-3-Clause licensed.
- The JA4+ algorithms, including JA4H, JA4T, and JA4L, are licensed under the [FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE). This license permits open-source and internal use. It restricts commercial redistribution. If you plan commercial use, review the license terms and contact FoxIO LLC about the JA4+ components.

See [`NOTICE`](NOTICE) for third-party attribution.
