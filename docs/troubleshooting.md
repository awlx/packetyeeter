# Troubleshooting

This guide covers common build, eBPF, deployment, and runtime issues.

## Build issues

### `protector.bpf.o: no such file or directory`

The collector embeds the compiled eBPF object. Build it before collector builds or full tests:

```bash
make bpf
make collector
```

On non-Linux hosts, use `make analyzer`, `make yeetctl`, or `make portable-test`; full collector builds need Linux eBPF tooling.

### `linux/bpf.h` or libbpf headers are missing

Install kernel headers and libbpf development packages for the target host. On Debian/Ubuntu-like systems:

```bash
sudo apt-get update
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r)
```

### eBPF compile fails with the wrong target architecture

`make bpf` derives `BPF_ARCH` from `uname -m`. Override it if cross-building or using a non-standard toolchain:

```bash
make bpf BPF_ARCH=x86
make bpf BPF_ARCH=arm64
```

## Collector startup issues

### Permission denied loading BPF or attaching XDP/TC

The collector must run as root or with the capabilities needed for eBPF and network attachment. The packaged unit grants:

```text
CAP_SYS_ADMIN CAP_NET_ADMIN CAP_BPF CAP_PERFMON CAP_NET_RAW
LimitMEMLOCK=infinity
```

Do not harden the collector with `PrivateDevices=true`, restrictive network namespaces, or capability drops unless you have verified BPF load, XDP attach, TC attach, and map access still work on the target kernel.

### Interface not found or XDP attach fails

Confirm the configured interface exists and supports the requested attachment mode:

```bash
ip link show
sudo ./packetyeeter-collector -i eth0 -analyzer-addr 127.0.0.1:9090 -v
```

Start on a non-production interface or maintenance window when testing new NICs, drivers, or kernels.

### Failed to apply `-dry-run`, `-allowlist` or `-policy`

The collector writes these settings to kernel maps before it attaches. If one
cannot be written completely, it exits without attaching, so it never enforces
with an incomplete allowlist or outside the requested dry-run. The host is not
filtered until the collector starts.

`no space left on device` in this error means a full map, not a full disk:
`-allowlist` and `-policy` each hold at most 1024 IPv4 and 1024 IPv6 CIDRs.
Merge adjacent CIDRs or drop entries covered by a wider one. With the packaged
unit, systemd retries every 5 seconds; the reason is in the log:

```bash
journalctl -u packetyeeter-collector -n 20 --no-pager
```

CIDRs that cannot be parsed are still skipped with a warning, so check the log
for `Invalid CIDR in allowlist` and `Failed to parse -policy rules`.

### Collector cannot connect to analyzer

Verify the analyzer gRPC listener, firewall rules, and collector `-analyzer-addr`:

```bash
ss -ltnp | grep 9090
journalctl -u packetyeeter-analyzer -n 100 --no-pager
journalctl -u packetyeeter-collector -n 100 --no-pager
```

With TLS, check the analyzer certificate and the name the collector verifies
(the `-analyzer-addr` host or `-analyzer-tls-server-name`):

```bash
openssl s_client -connect analyzer.example.net:9090 -CAfile ca.crt \
  -cert collector.crt -key collector.key -servername analyzer.example.net </dev/null
```

`certificate signed by unknown authority` means `-analyzer-tls-ca` does not
contain the analyzer's CA; `certificate is valid for X, not Y` means the SAN
list lacks the dialed name. A collector without a client certificate, or with
one from another CA, is dropped during the handshake when the analyzer has
`-tls-client-ca`. After rotating files, look for `Cannot reload` in either log.

## Runtime and operations

### Unexpected blocks or suspected false positives

Run the analyzer in dry-run mode while tuning:

```bash
packetyeeter-analyzer -dry-run -listen-addr 0.0.0.0:9090
```

Use allowlists for control-plane, monitoring, bastion, and trusted upstream CIDRs. Roll out enforcement gradually after reviewing logs, metrics, and `yeetctl list` output.

### Metrics or inspector are reachable from untrusted networks

Metrics endpoints and the analyzer inspector do not provide authentication. Bind them to loopback or trusted management networks, or place them behind firewall/VPN controls:

```bash
METRICS_ADDR=127.0.0.1:9091
EXTRA_ARGS="-inspect-addr 127.0.0.1:9092"
```

Only enable `-enable-pprof` temporarily and bind it to a trusted address.

### High-cardinality metrics are causing Prometheus pressure

Keep `-enable-high-cardinality-metrics=false` unless you need per-IP or per-fingerprint diagnostics. If enabled, use short retention or restricted scraping for the diagnostic job.

### JA4 database download logs "Primary JA4DB endpoint returned 404"

The free, keyless `ja4db.com` bulk-download API that JA4 fingerprint lookups
used to rely on has been removed or moved behind an authenticated account
upstream (as of 2026, requests to it consistently 404). This is expected and
non-fatal: the analyzer automatically falls back to FoxIO's public
`ja4plus-mapping.csv` (a smaller, community-maintained mapping with less
metadata per entry - no `observation_count`/`verified`/`certificate_authority`
fields), and falls back further to its on-disk cache from a previous run if
even that is unreachable. The `source` field logged in the "JA4 database
updated successfully" line (`primary`, `fallback`, or `cache`) shows which
one is currently loaded. JA4 lookups degrade gracefully to fewer hits; they
never block analyzer startup.

### Campaign detections are firing but no blocks appear

Attack campaign and carpet-bombing detections are observe-only aggregate
observations. They are emitted to logs, detection history, and metrics to show
blast radius and vector mix, but they do not send block commands by themselves.
Use `packetyeeter_ai_detections_action_total`, `packetyeeter_*_blocks_total`,
and `yeetctl list` to confirm whether a separate per-source detection path is
blocking traffic.

### A scrub node reports an attack but no address gets blocked

The analyzer blocks an address on a scrub node's evidence only if the source
answered that node's SYN cookie, so never with `-scrub-syn-cookies off` (the
default) or while the collector runs with `-dry-run`. A rising
`packetyeeter_scrub_unproven_signals_total` confirms this case. Drops, rate limits
and runtime rules on the node are not affected. See
[Blocks need proof of the source address](operations.md#blocks-need-proof-of-the-source-address).

### UDP campaigns are labeled `udp_flood`

`udp_flood` is the safe fallback when the analyzer does not have enough
destination/source port or protocol metadata to classify DNS, NTP, SSDP, CLDAP,
Memcached, or QUIC Initial traffic. Confirm collectors are reporting the
expected metadata, then inspect `attack_campaign_observed` logs for sample
destination ports before treating the vector as unknown reflection traffic.

### Baseline multipliers look high after startup

Adaptive campaign baselines need warmup samples per low-cardinality service key
(`protocol`, destination port bucket, and vector). Treat
`enough_samples="false"` and `baseline_enough_samples=false` as warmup, not as a
standalone attack signal. During warmup, compare campaign counters, source and
destination breadth, and block metrics instead of paging on multiplier alone.

### Management socket access fails

The collector and `yeetctl` must use the same socket path. The default is `/var/run/packetyeeter-collector.sock`:

```bash
sudo ./yeetctl -sock /var/run/packetyeeter-collector.sock list
```

Keep the socket local and restrict filesystem permissions to trusted operators.
