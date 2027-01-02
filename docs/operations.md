# Operations Guide

Use this checklist when deploying PacketYeeter into production-like environments.

## Deployment sequence

1. Build and deploy the analyzer first.
2. Start the analyzer with `-dry-run` so detections update logs and metrics without sending BLOCK commands.
3. Deploy one collector on a canary host with conservative thresholds and explicit allowlists for trusted networks.
4. Review structured logs, Prometheus metrics, and `yeetctl list`.
5. Tune thresholds and allowlists, then expand to a small host batch.
6. Disable dry-run only after canary behavior is understood.

## Listener exposure

Default listeners are convenient for labs but should be deliberately bound in production.

| Component | Listener | Default | Guidance |
| :--- | :--- | :--- | :--- |
| Analyzer gRPC | `-listen-addr` | `[::]:9090` | Plaintext and unauthenticated by default: anyone who can reach it can stream signals and, with `-enable-watch-api`, read the decision stream. On Linux, `[::]` binds IPv4 and IPv6 together, so an IPv6-only firewall rule leaves the IPv4 side open. The rule and filter settings calls (`-enable-rule-api`) need `-control-client-names`, unless `-insecure-rule-api` opens them to everyone. Turn on [mTLS](#tls-and-mtls), restrict the control-plane RPCs with `-control-client-names`, and firewall it to collectors and controllers on both address families. |
| Analyzer metrics | `-metrics-addr` | `:9091` | Bind to loopback/management networks or restrict with firewall/VPN. |
| Analyzer inspector | `-inspect-addr` | `127.0.0.1:9092` | Keep loopback unless placed behind trusted access controls. State-mutating routes are protected by a same-origin/DNS-rebinding guard; behind a reverse proxy, add the proxy hostname to `-inspect-trusted-hosts` so mutating requests are accepted. Read-only GETs are never gated. |
| Analyzer pprof | `-pprof-addr` | `:6060` when enabled | Enable only temporarily for diagnostics and bind securely. |
| Collector metrics | `-metrics-addr` | `:2112` | Scrape from Prometheus over a trusted network. |
| Collector management | `-socket` | `/var/run/packetyeeter-collector.sock` | Created with mode `0600` (owner-only); run `yeetctl` as the same user or relax with a group and chmod after start. |
| HAProxy SPOE | `-spoe-port` | `9876` | Expose only to the local HAProxy instance. |

## TLS and mTLS

The analyzer gRPC listener and the collector's connection to it are plaintext
by default, so existing deployments keep working. Plaintext is acceptable only
on a trusted, isolated network: without TLS, signals and block commands can be
read and forged by anyone on the path, and anyone who can reach the listener
can act as a collector.

| Mode | Analyzer | Collector |
| :--- | :--- | :--- |
| Plaintext (default) | no TLS flags | no TLS flags |
| TLS: collectors verify the analyzer | `-tls-cert`, `-tls-key` | `-analyzer-tls-ca` |
| mTLS: both sides verify each other | add `-tls-client-ca` | add `-analyzer-tls-cert`, `-analyzer-tls-key` |

Use mTLS in production. TLS alone encrypts traffic and authenticates the
analyzer, but still lets any client connect. TLS 1.2 is the minimum; Go's
default cipher suites are used and TLS 1.3 is preferred when both sides support
it. Inconsistent flags (a certificate without its key, `-tls-client-ca`
without `-tls-cert`, client flags without `-analyzer-tls-ca`, unreadable or
unparsable files) stop the process at startup.

### Creating a CA and certificates

A private CA dedicated to PacketYeeter keeps the trust decision narrow: any
certificate it signs can connect. Keep its key offline.

```bash
# CA (keep ca.key offline)
openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout ca.key -out ca.crt -days 3650 -subj "/CN=PacketYeeter CA"

# Analyzer: the SAN must match what collectors dial (-analyzer-addr host) or
# -analyzer-tls-server-name. IP literals need an IP SAN.
openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout analyzer.key -out analyzer.csr -subj "/CN=analyzer.example.net"
openssl x509 -req -in analyzer.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out analyzer.crt -days 365 \
  -extfile <(printf 'subjectAltName=DNS:analyzer.example.net,IP:10.0.0.5\nextendedKeyUsage=serverAuth')

# One client certificate per collector, and one per controller.
for name in collector-web01 controller.example.net; do
  openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$name.key" -out "$name.csr" -subj "/CN=$name"
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out "$name.crt" -days 365 \
    -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=clientAuth' "$name")
done
```

Certificate requirements:

- The analyzer certificate needs a SAN for every name or IP collectors dial;
  the CommonName is ignored for server verification. Use
  `-analyzer-tls-server-name` when collectors dial an address that is not in
  the SAN list (for example an IP behind a load balancer).
- Server certificates need `extendedKeyUsage=serverAuth`, client certificates
  `clientAuth`.
- Client certificates are identified by DNS SAN or CommonName for
  `-control-client-names`; give each controller a distinct name.

```bash
# Analyzer
packetyeeter-analyzer -tls-cert /etc/packetyeeter/tls/analyzer.crt \
  -tls-key /etc/packetyeeter/tls/analyzer.key \
  -tls-client-ca /etc/packetyeeter/tls/ca.crt \
  -control-client-names controller.example.net

# Collector
packetyeeter-collector -analyzer-addr analyzer.example.net:9090 \
  -analyzer-tls-ca /etc/packetyeeter/tls/ca.crt \
  -analyzer-tls-cert /etc/packetyeeter/tls/collector-web01.crt \
  -analyzer-tls-key /etc/packetyeeter/tls/collector-web01.key
```

Keys must be readable by the service user only (`chmod 0600`, owned by the
service user). The analyzer unit's `ProtectSystem=strict` still allows reading
`/etc`.

### Rollout

1. Issue certificates and enable `-tls-cert`/`-tls-key` on the analyzer.
   Plaintext collectors cannot connect from this point, so move collectors in
   the same change window, or run a second analyzer on another port.
2. Add `-analyzer-tls-ca` to collectors; check the collector log line
   `Connecting to analyzer...` shows `tls=true` and the stream stays up.
3. Add client certificates to every collector, then `-tls-client-ca` on the
   analyzer. Clients without a valid certificate fail the TLS handshake.
4. Add `-control-client-names`. It is required with `-enable-rule-api` and
   optional otherwise.

### Rotation

Certificates, keys and CA bundles are re-read without a restart: before each
new TLS handshake the file's modification time and size are checked, and the
file is parsed again when they changed. The analyzer also checks
`-tls-client-ca` every 10 seconds; when it changed, connections whose client
certificate no longer verifies against it are closed at once (logged as
`Closing connection: client certificate is not trusted by the reloaded
-tls-client-ca`), with their open streams. Other connections keep the
certificates they were established with until the analyzer closes them after
`-grpc-max-connection-age` (default `1h`, ±10%) plus
`-grpc-max-connection-age-grace` (default `30s`) for open streams; clients
then reconnect with a new handshake. So a rotated analyzer certificate or
client certificate is in use everywhere within about an hour. Collectors
reconnect on their own and are resynced; controllers holding a
`WatchDecisions` stream must reconnect too. Set `-grpc-max-connection-age 0`
to keep connections indefinitely.

- Replace files atomically (write to a temporary file in the same directory,
  then `mv`). A certificate and key that do not match yet, or a file that does
  not parse, is logged once per change as `Cannot reload ...` and the
  previously loaded material stays in use. Nothing crashes, so watch for that
  log line after rotating.
- To rotate the CA, first append the new CA to every CA bundle
  (`-tls-client-ca`, `-analyzer-tls-ca`), then issue new certificates, then
  remove the old CA.
- The analyzer does not check revocation lists. To cut off a compromised
  client certificate, rotate to a new CA: once the old CA is removed from
  `-tls-client-ca`, its clients are disconnected within about 10 seconds and
  cannot reconnect. Removing its name from `-control-client-names` needs a
  restart, which also ends its connections.

### Control-plane authorization

With `-control-client-names` set, only clients whose verified certificate has
a matching DNS SAN (case-insensitive) or CommonName (exact) may call
`PushRules`, `UpdateRules`, `ListRules`, `UpdateScrubSettings`,
`GetScrubSettings` and `WatchDecisions`; others get `PermissionDenied` and the
analyzer logs `Denied control-plane RPC`. `StreamSignals` and the lookup RPCs
stay available to every client with a valid certificate, so collectors need no
special names. Without it, every client that can connect can use
`WatchDecisions`, collectors included, so set it whenever collectors run on
hosts you trust less than your controller.

The rule and filter settings calls (`PushRules`, `UpdateRules`, `ListRules`,
`UpdateScrubSettings`, `GetScrubSettings`) are never open to all of them,
because whoever can call them decides what every scrub node drops or passes: an
analyzer with `-enable-rule-api` but no `-control-client-names` does not start.
For a lab without certificates, `-insecure-rule-api` serves them to every
client that can connect. Do not use it where anyone else can reach
`-listen-addr`.

#### Upgrading a controller that pushes rules without a client name

Older analyzers accepted `PushRules` from any client that could connect. An
upgraded one does not start with `-enable-rule-api` alone, and says so in its
log. Until it runs again, collectors keep the rules they hold up to their
`expires_at`, but nothing is analyzed and no new blocks or rules are sent. So
set up access before you upgrade:

1. Turn on mTLS on the analyzer, the collectors and the controller, as in
   [Rollout](#rollout).
2. Start the analyzer with `-control-client-names` listing the controller's
   certificate name, and check that a push from the controller succeeds. This
   works with the old version if it already has the flag.
3. Upgrade the analyzer and check a push again.
4. With `-rule-state-dir`, saved rules are restored whoever pushed them. Look
   for scopes you don't know with `yeetctl rules list`, and remove their rules
   with `yeetctl rules remove`.
5. Saved filter settings are restored too. Check the overrides with
   `yeetctl settings get`, above all `allowlist` and `policy`, and remove the
   ones you don't want with `yeetctl settings update -clear <setting>,...`.
   A `scrub-settings.json.corrupt-<time>` file means the analyzer refused the
   saved file as a whole and collectors use their flags; set again what you need.

If you cannot do this yet, remove `-enable-rule-api` to run without pushed
rules, or stay on the old version.

`-scrub-client-names` limits the other direction: with it, only the listed
scrub collectors are sent rules and filter settings and can report a status.
Without it, any client that can connect can announce itself as a scrub
collector and receive them, including the allowlist; the analyzer warns about
this at start. Set both lists in production. Certificates must be checked in
both directions: a collector without `-analyzer-tls-ca` takes rules and
settings from whatever answers at `-analyzer-addr`.

## Analyzer commands in `yeetctl`

`yeetctl health`, `yeetctl rules`, `yeetctl settings` and `yeetctl watch` talk to the analyzer's gRPC listener (`rules diff` only reads
a local file). The connection flags match the collector's and go after the
subcommand:

| Flag | Default | Notes |
|---|---|---|
| `-analyzer-addr` | `127.0.0.1:9090` | Analyzer `-listen-addr`. |
| `-analyzer-tls-ca` | empty | CA bundle that verifies the analyzer; enables TLS. |
| `-analyzer-tls-cert`, `-analyzer-tls-key` | empty | Client certificate for mTLS. Must carry a name in `-control-client-names` for every command except `health` and `rules diff` when that is set. |
| `-analyzer-tls-server-name` | host of `-analyzer-addr` | Name to verify in the analyzer certificate. |
| `-timeout` | `15s` | Not for `watch`. |

```bash
TLS="-analyzer-addr analyzer.example:9090 -analyzer-tls-ca /etc/packetyeeter/tls/ca.pem \
     -analyzer-tls-cert /etc/packetyeeter/tls/controller.pem -analyzer-tls-key /etc/packetyeeter/tls/controller-key.pem"

yeetctl health $TLS            # add -json for the HealthResponse
yeetctl rules push $TLS -dry-run rules.json
yeetctl rules push $TLS rules.json
yeetctl rules list $TLS                       # -scope, -counters and -json too
yeetctl rules upsert $TLS one-rule.json       # leaves the scope's other rules
yeetctl rules remove $TLS -scope controller-1 rule-a rule-b
yeetctl settings get $TLS
echo '{"udpPpsPerSource": 5000}' | yeetctl settings update $TLS -
yeetctl settings update $TLS -clear udp_pps_per_source
sudo yeetctl rules diff -rule-state-dir /var/lib/packetyeeter rules.json
yeetctl watch $TLS -json | jq .
```

- `health` prints whether the analyzer is serving, its version, start time and
  components: `enforcement` (`enforcing`, `dry-run` or `stopped` by the kill
  switch), connected collectors, and whether the rule and watch APIs are
  enabled. It exits 0 when healthy, 1 when unhealthy or unreachable, 2 on
  usage errors. `Health` is not a control-plane RPC: `-control-client-names`
  does not restrict it, so any client that can connect can read these fields.
  An analyzer older than this release answers `Unimplemented`.
- `rules push <file|->` reads a `RuleSet` as protobuf JSON (field names as in
  the proto or lowerCamelCase, enums by name, timestamps as RFC 3339) and
  rejects unknown fields. `-scope` overrides the file's scope. The set
  **replaces** every rule of the scope (see [Runtime rules](#runtime-rules));
  a set without rules removes them all and needs `-allow-empty`. Before
  sending, it runs the checks the analyzer runs on one scope (valid, unexpired
  rules, unique ids, collector limits, 3 MiB); only the analyzer can check the
  limits across all scopes. `-dry-run` stops there and prints the set that
  would be sent, without connecting. The reported collector count is the
  analyzer's `PushRulesAck.collectors`.
- `rules diff <file|->` compares a rule file with `scrub-rules.json` in the
  analyzer's `-rule-state-dir` (default `/var/lib/packetyeeter`), without
  contacting the analyzer; `rules list` asks it instead. The file exists only
  when the analyzer runs with `-rule-state-dir` and has accepted a change. Run it on the analyzer host as a user that can read
  the file (mode 0600). Rules in the file that have expired are ignored,
  because the analyzer no longer sends them. It exits 0 when the scope matches,
  1 when it differs, 2 on errors; `-json` prints the difference as JSON.
- `rules list` prints the unexpired rules the analyzer holds. `-scope X -json`
  prints that scope as a `RuleSet` that `rules push` accepts. `-counters` adds
  what each rule matched and dropped, summed over the scrub collectors; with
  `-json` it prints the whole `ListRulesResponse`, with the
  [counters](#rule-counters) of each collector.
- `rules upsert <file|->` reads the same file as `rules push`, but adds or
  replaces only the rules in it. `rules remove -scope X <id>...` removes
  single rules. Both change everything or nothing.
- `settings get` prints the overrides and, per scrub collector, the values in
  force, its startup values where they differ, and what it could not apply.
  `settings update [-clear name,...] [file|-]` reads a `ScrubSettings` as
  protobuf JSON and changes only the settings in it; `-clear` ends an override.
  `-expires-in 2h` limits how long the settings in the file last;
  `-allow-broad-prefixes` is needed for very short prefixes.
  `-dry-run` validates and prints the request without connecting. See
  [Built-in filter settings](#built-in-filter-settings).
- `watch` streams `WatchDecisions` until Ctrl-C (exit 0), one line per
  decision: receive time, kind (`command`, `campaign`, `fingerprint`,
  `rule_counters`) and fields; for `rule_counters` these are totals over all
  rules, and `-json` has each rule. `-json` prints each `Decision` as one line of
  protobuf JSON (NDJSON); `bytes` fields such as `ip` are base64 there.
  `-subscriber` sets
  the name the analyzer logs (default `yeetctl@<hostname>`). Each `watch` uses
  one of the analyzer's `-watch-max-subscribers` slots, and there is no
  replay or reconnect: the command exits 1 when the stream ends with an error
  (for example on analyzer restart or `-grpc-max-connection-age`).

## systemd hardening notes

The analyzer is userspace-only and can run with normal hardening such as `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, and a narrow `ReadWritePaths=/var/lib/packetyeeter`.

The collector is intentionally less restricted because it loads eBPF, attaches XDP/TC programs, opens raw/network resources, and uses pinned kernel maps. It needs BPF/network capabilities and `LimitMEMLOCK=infinity`. Avoid adding hardening directives that hide devices, remove BPF capabilities, block network address families, or prevent kernel map/program access unless validated on the target kernel.

## Staged tuning

- Begin with analyzer `-dry-run`.
- Keep `-enable-high-cardinality-metrics=false` during normal operations; turn it on only for short diagnostic windows.
- Set allowlists for monitoring systems, load balancers, bastion hosts, health checks, and upstream trusted proxies.
- Watch `packetyeeter_*_blocks_total`, reputation scores, AI detections, SPOE queue depth/drops, and collector/analyzer logs before enabling enforcement.
- Per-IP and per-JA4 reputation penalties accumulate. Analyzer defaults apply
  finite score caps (`-reputation-ip-score-cap=200`,
  `-reputation-ja4-score-cap=200`, `-reputation-asn-score-cap=500`; `0` =
  uncapped) so scores can still clear the ban threshold with headroom but cannot
  run away indefinitely. Re-baseline in `-dry-run`, review reputation scores and
  `packetyeeter_*_blocks_total`, and tune allowlists/thresholds/caps before
  enabling enforcement.
- Collector `-udp-frag-mode` defaults to `rate` (rate-limit fragmented UDP / IPv6
  fragments instead of hard-dropping them). Use `drop` only when restoring the
  legacy unconditional drop is intentional. See [Fragments](#fragments).
- Treat UDP reflection campaign labels as observability metadata. The analyzer can distinguish common vectors such as DNS, NTP, SSDP, CLDAP, Memcached, and QUIC Initial only when existing signal metadata carries useful port or protocol hints; ambiguous UDP campaigns remain labeled `udp_flood`.
- Treat adaptive campaign baselines as rollout context, not enforcement. During analyzer startup or a new service/vector mix, `baseline_enough_samples=false` means the EWMA is still warming up; compare `baseline_current_rate`, `baseline_rate`, and `baseline_multiplier` only after enough samples have accumulated for that service key.
- The adaptive baseline caps how fast it can rise per observation (`MaxGrowthPerObservation`, default 1.5x) to resist slow-ramp attacks that try to normalize themselves into the baseline; if legitimate traffic grows unusually fast, the baseline may lag for a few observation cycles before catching up. See `docs/observability.md` for details and tuning guidance.
- Campaign/carpet-bombing detections are observe-only: they do not mutate
  reputation for a representative sample IP/ASN. Use campaign metrics and
  inspector views for tuning; do not expect campaign membership alone to raise
  ban scores.
- On dual-stack hosts, the collector now emits IPv6 ICMP/UDP flood and
  incomplete-handshake signals (previously IPv4-only). Expect new IPv6
  detections after upgrading; stage with analyzer `-dry-run` and verify IPv6
  allowlists (health checks, monitoring, upstream proxies) before enforcing.
- Roll back by re-enabling dry-run or stopping collectors before changing eBPF-related systemd hardening.

## Sustained-download detection rollout

Sustained-download detection selects on duration and breadth rather than rate,
so its thresholds cannot be inherited from rate-limit tuning. It ships disabled,
and enabling detection does not enable blocking.

1. Enable the collector inputs. Set `-egress-accounting` on one collector and
   confirm `packetyeeter_egress_volume_signals_total` and
   `packetyeeter_egress_bytes_reported_total` are advancing. Without this only
   the breadth/shape path can ever fire: HAProxy cannot report transferred bytes
   over SPOE, so eBPF TC egress counters are the only byte source.
   Raise `-egress-min-bytes` if the signal stream is noisier than expected.
2. Enable detection only. Start the analyzer with `-sustained-enabled` and
   without `-sustained-enforce`. Every decision is logged as
   "detect-only, not blocking" and counted under
   `packetyeeter_sustained_decisions_total{outcome="would_block"}`.
3. Tune from the inspector, not from guesswork. `GET /api/sustained` reports,
   per client, which thresholds it is under (`blockers`) and how close it is to
   each (`margins`, as a percentage). Sort with `?by=bytes|requests|resources|sections`.
   Clients sitting at 90-100% on every margin are the ones the thresholds are
   about to catch; review those before enforcing.
   - Note the two paths are independent. `path: "shape"` means breadth with no
     byte floor at all, which is the enumeration case; `path: "volume"` means
     bulk transfer. If ordinary deep usage (a CI job, a package mirror client)
     is landing in the shape path, lower
     `-sustained-max-resources-per-section-percent` rather than raising the
     resource minimum.
4. Watch capacity. A growing `packetyeeter_sustained_client_evictions_total`
   means more clients share the window than `-sustained-max-clients` allows, so
   detection is being applied to an arbitrary subset. Raise the ceiling before
   trusting the results.
5. Enforce on one analyzer. Add `-sustained-enforce`. Expect
   `packetyeeter_sustained_held_clients` to become nonzero and stay there:
   blocking removes the byte evidence that selected the client, so the hold is
   what keeps the block in place. A hold that never drains means blocked clients
   are not backing off; `-sustained-max-hold-seconds` bounds it regardless.
6. Keep the analyzer-wide kill switch reachable (see below). It is not specific
   to this detector, which is the point: if traffic is being blocked that should
   not be, stopping it should not require identifying the responsible detector
   first.

Allowlisted IPs are skipped entirely. Verified crawlers are not - they get their
request and byte floors multiplied by `-sustained-reputation-factor`, so a
verified crawler that starts mirroring the site is still caught. If a verified
crawler is being caught legitimately, allowlist it rather than raising the
factor for everyone.

## Bot verification

Requests whose User-Agent claims a DNS-verifiable crawler (Googlebot, Bingbot,
Baiduspider, YandexBot, facebookexternalhit, Twitterbot, Slackbot) are checked
with reverse and forward-confirming DNS. The verdict is cached per IP (1 hour;
transient DNS failures 1 minute).

The lookups run on a bounded worker pool (16 workers, 1024 queued lookups), not
on the collector's signal stream: a PTR server that never answers can no longer
stall signal processing. In-flight lookups are de-duplicated per IP. The DNS
budget is unchanged (5 seconds for reverse plus forward together), and
in-flight lookups are cancelled on analyzer shutdown.

Until an IP has a cached verdict, its requests are handled as follows:

- **Pending** (for at most the 5-second DNS budget per IP, counted from its
  first pending request, whether the lookup is queued, running, or could not
  be queued yet because the queue was full): the request is unverified. It
  gets neither the verified-bot exemption (no positive signal, no raised
  sustained-download floors) nor the impersonation penalty. The heuristics a
  verified crawler would be exempt from are skipped: header order, `sec-ch`,
  `Sec-Fetch-*`, `Accept`, TLS version, JA4 rotation, the bot-keyword
  User-Agent signal, the known-bot JA4DB match and the missing
  `Accept-Language`/cookies/`Referer` signals. Rate limits, error and path
  tracking, threat intel and the reputation threshold apply as for any
  client. An IP cannot get a new pending window until a minute after its
  last one ended, unless a verdict arrived in between.
- **Dropped** (the pending window is used up, or more than 65536 IPs are
  pending at once): the request is handled as a plain unverified client, with
  all heuristics, so a lookup flood cannot switch them off indefinitely. A
  lookup that could not be queued is retried on the IP's next request.
- **Revalidating** (verified before, verdict expired less than an hour ago):
  pending until the new verdict arrives, without using up the window, so a
  lookup flood cannot strip known crawlers of their exemption at expiry.

Verdicts are cached in two pools of 50000 IPs each, one for verified crawlers
and one for failed or incomplete verifications. When a pool is full its oldest
verdict is evicted, so fake crawler claims can only push out other failed
claims, never a verified crawler, and new verdicts are always cached.

Requests after the lookup completes get the cached verdict: verified bots are
exempt, impersonators are penalised. In practice the first request or few from
a new crawler IP are unverified rather than verified or penalised. This errs
towards neither blocking nor allowlisting on an unconfirmed claim.

Watch `packetyeeter_bot_verification_queue_depth`,
`packetyeeter_bot_verification_queue_drops_total` and
`packetyeeter_bot_verification_cache_evictions_total`. Sustained drops or
unverified-pool evictions mean
lookups are slow or a flood of new bot-claiming IPs is arriving; check
resolver latency before anything else.

## Runtime enforcement kill switch

`POST /api/enforcement/stop` on the analyzer's inspector suppresses every
enforcing command the analyzer would issue - from all detectors - while leaving
detection, scoring, metrics, and the reporting surfaces running.

```bash
curl -sS -X POST http://127.0.0.1:9092/api/enforcement/stop \
  -H 'Content-Type: application/json' \
  -d '{"reason":"INC-1234 blocking legitimate CI traffic"}'

curl -sS http://127.0.0.1:9092/api/enforcement
```

- It complements `-dry-run` rather than duplicating it. `-dry-run` is a
  deployment decision fixed at startup; this is an incident response reachable
  in seconds, without a restart and without editing a unit file.
- Relieving commands - unblock and allowlist - keep flowing. The switch is
  pulled precisely when a block is wrong, so suppressing the commands that undo
  a block would make the incident worse.
- It is one-way. Resuming enforcement requires a config change and a restart,
  which leaves a record of the decision. The state is not persisted, so a
  restart returns to whatever the deployed configuration says - if you stopped
  enforcement because a threshold is wrong, fix the threshold before restarting.
- It is same-origin guarded like every other mutating inspector endpoint, so the
  inspector must stay on loopback or behind trusted access controls (see
  "Listener exposure").
- Alert on `packetyeeter_enforcement_stopped == 1`. Because it survives until a
  restart, an unnoticed kill switch means the fleet has been silently
  detect-only, possibly for days. `packetyeeter_enforcement_suppressed_commands_total`
  shows how much enforcement is being withheld.

## Fragments

Both modes check fragments like this (`-udp-frag-mode rate`, the default):

| Packet | Handling |
|---|---|
| First fragment, or IPv6 atomic fragment | Same checks as an unfragmented packet: rules, rate limits, bad TCP flags, SYN cookies |
| Later fragment | Counts against the source's ICMP or UDP limit by protocol; ports and TCP flags are unknown, so rules on them do not match |
| Later IPv6 fragment whose Next Header is an extension header | Counts against the UDP limit, since its protocol is unknown |
| TCP fragment that splits the 20-byte TCP header | Dropped (`malformed`) |
| IPv6 first fragment that ends inside its extension headers, or before the end of the TCP or UDP header | Dropped (`malformed`) |
| IPv6 packet with two Fragment headers | Dropped (`malformed`) |

For protocols other than TCP and UDP, an IPv6 first fragment is not checked for
a complete upper-layer header.

Dropping a first fragment is enough to stop the packet: the receiver cannot
reassemble it. `-udp-frag-mode drop` also drops every IPv6 fragment and every
fragmented IPv4 UDP packet, logged as `udp_frag`. That includes later IPv6
fragments that split the TCP header; the other `malformed` drops above keep
their reason.

Real senders do not split the TCP header, so the `malformed` drops should only
hit attacks. To check a node before enforcing, run it with `-dry-run` and watch
`packetyeeter_kernel_incidents_total{reason="malformed"}` and the logged sources.
Sources that send large fragmented pings over IPv6 can now reach the ICMP limit
(100 packets per second and source).
Exempt a source with the allowlist (on scrub nodes `DROP` rules still apply to
it), or on scrub nodes a destination's TCP fragments over IPv4 with a `PASS`
rule for protocol 6 and `fragment: true`.

## Scrub mode

`-mode scrub` turns a Linux server into an inline scrubber. Edge routers send
traffic for an attacked address to the node's outside port (`-i`); `xdp_scrub`
drops attack traffic with the same checks as host mode (blocked IPs, `-policy`,
bad TCP flags, fragment policy, ICMP/UDP rate limits) and forwards the rest out
of the inside port (`-inside-if`) at XDP speed. Replies take the normal path
and never cross the node.

```bash
sudo packetyeeter-collector -mode scrub -i eth0 -inside-if eth1 -dry-run
```

Requirements, checked at start-up (the collector refuses to start otherwise):

- Linux 5.15 or newer, and native XDP on both ports (`-allow-generic` for labs).
  At start-up the collector logs one `Scrub port attached` line per port, with
  its XDP mode and driver XDP features (Linux 6.3+). It warns if the outside
  driver lacks `XDP_REDIRECT`, or if the inside driver lacks `ndo_xdp_xmit`,
  which makes the kernel drop every forwarded frame. With `-allow-generic`, a
  generic inside port forces the outside port to generic too.
  `yeetctl nic-check` runs the same checks before deployment;
  [scrub-hardware.md](scrub-hardware.md) covers NIC choice and tuning.
- `net.ipv4.ip_forward=1` and `net.ipv4.conf.<outside>.forwarding=1`, plus
  `net.ipv6.conf.all.forwarding=1` and `net.ipv6.conf.<outside>.forwarding=1`
  when the node has a global IPv6 address on either port or any IPv6 route
  (other than link-local/multicast) out of the inside port, e.g. a route via a
  link-local next hop. The kernel forwards whatever XDP cannot (no neighbour
  entry yet, TTL expiry, MTU, VLAN-tagged frames) and keeps forwarding if the
  collector stops. `bpf_fib_lookup` checks the outside port's own setting, so
  the per-port sysctls matter even with the global one set.
- `rp_filter` 0 or 2 on the outside port: attack sources are spoofed, and strict
  mode drops them in the kernel path.

Routing:

- Protected prefixes must be routed via the inside port only.
- The inside network must not learn the redirect route, or forwarded traffic
  loops back to the edge; `packetyeeter_scrub_ttl_expired_total` rising is the
  symptom.
- Multicast and link-local destinations, ARP and IPv6 neighbour discovery
  (ICMPv6 133-137 with hop limit 255) always reach the local stack unchecked, so
  routing protocols and neighbour resolution keep working.
- Unicast traffic to the node's own addresses (BGP and management addresses,
  VIPs on `lo`, port addresses) is checked against `blocked_ips` and `-policy`
  (honouring the allowlist and monitor mode) and otherwise passed to the local
  stack. The bad-flags, fragment and ICMP/UDP rate-limit checks are not
  applied: they are sized for forwarded traffic and would throttle the node's
  control plane. Up to 4096 addresses per family are tracked; start-up fails if
  the node has more, and later overflows are logged once until they clear.

Readiness and failure:

- `GET /readyz` on `-metrics-addr` returns 200 only while `xdp_scrub` is
  attached, the inside port is up and a redirect target, and forwarding is
  enabled; otherwise 503 with the reason. Use it to decide whether the node may
  be a next hop.
- Analyzer stream: not part of readiness by default. Without the analyzer the
  XDP data plane keeps filtering with the rules, blocks and per-source limits
  it has; it only stops receiving new rules and blocks. The node is then
  *degraded*: `/readyz` still returns 200, with a second body line such as
  `degraded: analyzer stream down for 42s`, and
  `packetyeeter_scrub_analyzer_stream_up` drops to 0 while
  `packetyeeter_scrub_analyzer_stream_down_seconds` counts up (from start-up
  if no stream has delivered rules yet). The stream only counts as up once
  it has delivered the analyzer's rule set (an empty set counts). Alert on it; do not pull the node from
  redirects for it, since the alternative is unscrubbed traffic.
- `-readyz-analyzer-grace` > 0 opts into gating: `/readyz` is 503 until the
  first rule set arrives from the analyzer, and again once the stream has
  been down longer than the grace period. A stream that ends before
  delivering rules (refused at collector capacity, dropped at once) does not
  restart that period. Only use it where a node without fresh rules is worse
  than no scrubbing at all.
- On SIGTERM the node reports 503 for `-readyz-drain` before detaching, so
  traffic can move away first. The control plane (analyzer block commands,
  block expiry, `local_addrs` sync, incident reporting) keeps running during the
  drain; `xdp_scrub` is detached before `xdp_pass_inside` so in-flight
  redirects are not dropped.
- If the collector crashes, the kernel detaches XDP and keeps forwarding
  unscrubbed traffic: the node fails open, never blackholes.

Slow-path limit: packets that need the kernel (TTL <= 1, oversize with DF,
destinations without a neighbour entry, routes out of other ports, IPv4
options, forwarding disabled) are capped at `-scrub-slow-path-pps` (default
100000, 0 = unlimited) across all CPUs, so floods aimed at the slow path cannot exhaust the kernel or
its neighbour table (a random-destination flood into a connected IPv6 /64).
The budget is split evenly over CPUs, so traffic concentrated on one RX queue
hits its share sooner. The tradeoff: while the cap is reached, legitimate
slow-path packets are dropped too, which delays neighbour resolution for new
destinations and suppresses ICMP errors (time exceeded, packet too big) until
the next second. VLAN-tagged traffic, which always takes the slow path, is not
counted unless it has IPv4 options. Watch
`packetyeeter_scrub_slow_path_limited_total`; in `-dry-run` over-limit packets
are passed and only counted. Size the cap above the normal slow-path rate (`rate(packetyeeter_scrub_packets_total{verdict="slow_path"})`).

Rollout: start with `-dry-run` (drops are logged as incidents and forwarded),
compare `packetyeeter_kernel_incidents_total` with expected attack traffic,
then remove `-dry-run`. Scrub nodes do not run SPOE, JA4H or egress accounting.

Incomplete-handshake signals work on scrub nodes too, tracked in XDP: replies
bypass the node, so a handshake counts as complete when the client's first ACK
arrives rather than after the server's SYN-ACK. Only SYNs the node actually
forwarded in XDP are tracked; any ACK without SYN or RST on the same 4-tuple
closes the entry, even one the kernel forwards. The node cannot check that ACK
against the server's sequence number, so a sender that follows each SYN with a
blind ACK avoids these signals; the per-source rate limits and blocks still
apply. Signals reach the analyzer after
`-handshake-timeout` (default `3s`) and use the same `-ddos-min-incomplete`
threshold as host mode. Handshake RTT (JA4L) needs the SYN-ACK and is not
available in scrub mode.

Scrub nodes keep these entries in `scrub_handshakes(_v6)` (`bpftool`
truncates both names to `scrub_handshake`). By default they use per-CPU LRU
lists, which keep a random-source SYN flood from serialising every CPU on one
LRU lock. The kernel splits a per-CPU LRU map's entries evenly over every
possible CPU (`/sys/devices/system/cpu/possible`), and a CPU only evicts its
own, so the collector sizes the maps at start-up for the online CPUs: each
online CPU gets 1/n of 500k entries per family, and the map has that share
times the possible CPUs. On hosts where all possible CPUs are online that is
500k, as before. `-scrub-handshake-lru` selects the layout:

- `auto` (default): per-CPU lists sized as above, up to 1M entries per family.
  If that is not enough (more than twice as many possible as online CPUs,
  typical of VMs with CPU hotplug headroom), the maps fall back to one common
  LRU list with 500k entries.
- `percpu`: always per-CPU lists, at most 1M entries (rounded down to a
  multiple of the possible CPUs, as the kernel does); with many more possible
  than online CPUs each online CPU then holds less than its share.
- `common`: one LRU list with 500k entries shared by all CPUs. No CPU evicts
  early, but inserts contend on one lock: on the veth bench (3 sender CPUs) a
  random-source SYN flood cost 41% of the forwarding rate with it against 34%
  with per-CPU lists.

The maps preallocate about 105 bytes per IPv4 and 129 bytes per IPv6 entry:
about 111 MiB for the pair at 500k entries, 223 MiB at 1M. With `auto` or
`percpu`, a host with more possible than online CPUs (but at most twice as
many) gets more than 500k entries, up to twice the memory of earlier releases;
set `-scrub-handshake-lru common` to keep 500k entries per family if that
memory matters more than lock contention. The collector logs the chosen mode,
entries, per-CPU share and estimated memory at start-up ("Scrub handshake maps
sized"), and warns if it cannot read `/sys/devices/system/cpu/online` (it then
sizes for all possible CPUs). With per-CPU
lists a CPU taking most of a flood still evicts its own oldest entries sooner
than the total size suggests. A SYN evicted before its ACK is never reported.

A connection's SYN and first ACK must cross the same scrub node. With several
nodes, keep ECMP hashing on the 5-tuple, and expect a short burst of
incomplete-handshake signals whenever flows move: a node draining or joining,
or the redirect being withdrawn. A SYN lost between the node and the victim is
retransmitted after about 1s and again after 3s, so on a congested victim link
some legitimate clients exceed the default timeout; raise
`-handshake-timeout` if that shows up as false positives.

### Blocks need proof of the source address

A scrub node sees no replies, so it cannot tell a real source address from a
made-up one: bad TCP flags, open handshakes, finished-looking handshakes and
UDP or ICMP floods can all carry any address. The one proof it can get is an
answer to its own SYN cookie ([SYN cookies](#syn-cookies)), which only the
holder of the address receives. So the analyzer blocks an address
(`BLOCK_IP`) on a scrub node's packet evidence only if the source answered
that node's SYN cookie before the reported traffic began, and no longer than
`-scrub-syn-cookie-ttl` before it. This covers rate-limit blocks, reputation blocks, AI
detections and fan-out. The collector marks such reports (`source_verified` in
the signal); all others are *unproven*.

| `-scrub-syn-cookies` | Address blocks from scrub evidence |
| --- | --- |
| `off` (default), or any mode with the collector's `-dry-run` | never |
| `auto` | only sources that answered while a destination they contacted was being challenged |
| `on` | sources that opened a TCP connection through the node |

A [`TUNE` rule](#options-per-destination) that turns challenges on for one
destination counts too: while it is installed, sources that answered there are
proven, also on a node whose `syn_cookie_mode` setting is `OFF`.

Each poll reports up to 1000 proven and 1000 unproven sources per kind of
evidence and address family, so made-up sources cannot crowd out proven ones.

Unproven evidence still counts in the detection metrics and in attack
campaigns, which never block, however much of it there is. It does not feed the rate limiters (whose
per-ASN budget is shared by a whole network), reputation, AI windows,
baselines, patterns or threat-intel lookups, so it cannot tip a later decision
about that source or another one. With
`-scrub-broadcast-requires-trusted-evidence` it does not admit `Broadcast`
blocks to scrub nodes either.

Unchanged: per-packet drops, the UDP and ICMP rate limits, runtime rules,
`-policy` and SYN cookies on the node itself; everything reported by
host-mode collectors, which see both directions; and HAProxy evidence (signal
source `SOURCE_SPOE` or `SOURCE_HAPROXY`), which needs a real connection. AI
and sustained-download blocks decided on those still reach scrub nodes through
`Broadcast`. An unproven report never triggers a block itself, not even of a
source whose reputation other evidence has already pushed over the threshold:
one spoofed packet would be enough to renew the block of a shared address.

What this costs: a real source that floods UDP or ICMP and never answered a
SYN cookie is held to the per-source limit on each node, not cut off. Use a
runtime rule for the attacked destination. The proof is not perfect either:
until the TTL expires, others can still send packets with a verified address.
A shorter `-scrub-syn-cookie-ttl` narrows that at the price of more challenges.
Keep it at a minute or more: open handshakes are reported only after
`-handshake-timeout`, and a source that was verified again in the meantime
counts as unproven for them.
A cookie can also be guessed blindly, with millions of tries per 4-tuple; in
`oos` style that shows as a surge of
`packetyeeter_scrub_syncookie_total{event="invalid"}`.

Upgrades: a scrub collector older than this sends no `source_verified`, so an
upgraded analyzer blocks nothing on its evidence. Upgrade the scrub collectors
first if you rely on these blocks. An older analyzer ignores the field and
blocks as before.

Trying it out:

1. Run the new analyzer with `-dry-run`.
   `packetyeeter_scrub_unproven_blocks_withheld_total` counts reports that
   would have led to a rate-limit block before, and
   `packetyeeter_scrub_unproven_signals_total{type}` shows what was reported.
2. If you want address blocks from scrub nodes, choose the SYN cookie settings
   with the collector's own `-dry-run` as described under
   [SYN cookies](#syn-cookies), then turn challenges on for one node. A
   collector in `-dry-run` challenges nobody, so all its evidence stays
   unproven.
3. With challenges on, `packetyeeter_scrub_syncookie_verified_sources` rises
   and `packetyeeter_rate_limit_exceeded_total` shows the blocks that remain.
   Then take the analyzer out of `-dry-run`.

### Blocks with several scrub nodes

ECMP gives each node only part of a source's
traffic, so a `BLOCK_IP` the analyzer decides from scrub collectors' signals
(about [proven sources](#blocks-need-proof-of-the-source-address))
can be sent to every connected scrub collector, not only the one whose signal
crossed the threshold. This fan-out is off unless the analyzer runs with mTLS
(`-tls-client-ca`) and `-scrub-client-names` lists the scrub nodes'
certificate names (DNS SAN or CommonName), for example
`-scrub-client-names scrub-1.example.net,scrub-2.example.net`. A *trusted
scrub stream* is one whose verified certificate is on the list and that
announced scrub mode; the announced role alone is not trusted. With the list
empty the analyzer logs at start-up that fan-out is off, and each scrub node
only gets the blocks decided from its own signals. A stream that announces
scrub mode with an unlisted certificate is logged once and still gets its own
blocks, but no runtime rules or filter settings: list every scrub node.

What decides a block on a trusted scrub node: the analyzer keeps a second
rate limiter (same limits) and a second reputation score that only trusted
scrub streams feed. A trusted scrub stream is judged on that trusted-only
state alone: it gets a rate-limit or reputation block only when the
trusted-only state crosses the threshold, and then the block also fans out to
every other trusted scrub stream. Signals from several trusted nodes still
add up, so a source split across them is judged on their trusted total. The
shared state (fed by every stream) neither blocks a source on a trusted
scrub stream nor spares it: when only the shared rate limiter (per IP or per
ASN) tripped, the trusted stream gets no block, the shared reputation is
still penalized, `packetyeeter_scrub_shared_only_blocks_skipped_total{kind="rate_limit"}`
counts the skip, and the signal goes on to the AI engine, baseline, pattern,
entropy, sustained-download and reputation checks like any other. Only trips
that block are counted in `packetyeeter_rate_limit_exceeded_total` and the
currently-blocked gauges. The reputation check uses the trusted reputation
alone, so untrusted rewards (for example a browser JA4) to the shared score
cannot spare a source; a shared-only crossing counts in
`packetyeeter_scrub_shared_only_blocks_skipped_total{kind="reputation"}`.
Host-mode collectors and untrusted streams are judged on the shared state as
before and get their own blocks. With `-scrub-client-names` empty no stream
is trusted and all of this is off: every stream is judged on the shared
state, exactly as without this feature.

What is and is not protected (with `-scrub-client-names` set):

- A collector outside the allowlist (a host-mode collector, an unlisted
  certificate, or any client on a plaintext listener) cannot get a source
  blocked on any trusted scrub node through the rate limit or reputation:
  draining the shared bucket or pushing the shared reputation over the
  threshold blocks the source only on streams outside the allowlist that
  report it, never on a trusted scrub node. Nor can it exempt a source (or a
  whole ASN) from analysis on the scrub layer by keeping the shared bucket
  drained, or spare it a trusted reputation block by raising its shared
  reputation. It also cannot stop another collector's block: the 60-second
  dedup is per collector, so a block it got does not suppress another node's
  own block, a trusted fan-out or a `Broadcast` of the same source.
- It still feeds the shared per-source state (rate limit, reputation, AI
  windows) and is blocked on that state itself.
- Only rate-limit trips from trusted streams feed the trusted reputation; AI
  and bot-verification penalties do not. So with the list set, trusted scrub
  nodes get reputation blocks only from repeated trusted rate-limit trips;
  other reputation-driven blocks reach them only through `Broadcast`.
- AI detections and sustained-download holds use `Broadcast`, which is judged
  on the *shared* evidence (AI windows fed by every stream) and by default
  sends to every collector, trusted scrub nodes and host-mode collectors
  included, exactly as with the list empty. So untrusted streams can drive an
  AI or sustained-download block that reaches every trusted scrub node; this
  is how scrub nodes, which load no TC programs or SPOE and so see few L7 or
  sustained-download sources themselves, get those blocks at all.
- `-scrub-broadcast-requires-trusted-evidence` (off by default) makes
  `Broadcast` skip trusted scrub collectors unless a trusted scrub stream sent
  *any* signal for that source, proven by a SYN cookie answer, in the last 10
  minutes. With `-scrub-syn-cookies off` everywhere it therefore keeps all
  `Broadcast` blocks off the trusted scrub nodes. That evidence is
  global, not per node: one trusted scrub report admits the `Broadcast` to
  *all* trusted scrub nodes, after which untrusted streams can still drive it.
  A `Broadcast` sent before the trusted report is sent again to the scrub
  nodes when the AI engine repeats it within 60 seconds. Turning it on keeps
  most AI and sustained-download blocks off the scrub layer, because scrub
  nodes rarely report those sources. It requires `-scrub-client-names`; the
  analyzer refuses to start without it and logs at start-up when it is on.
- Restrict who can connect at all with mTLS and a firewall; the allowlist
  does not.

With `-scrub-broadcast-requires-trusted-evidence`, the trusted-report set
holds at most 200000 sources; at that size an insert evicts a sampled old
entry (`packetyeeter_scrub_evidence_evictions_total`), and
`packetyeeter_scrub_evidence_entries` shows its size. Without the flag the
set is not kept and both stay at zero.

Each node expires a block from the time it received it and its own
`-block-duration`, so nodes can drop a fanned-out block at slightly different
times. Dry-run and the kill switch are checked before the dedup, once per
decision. The dedup suppresses a repeat `BLOCK_IP` to a collector that had
one for the same source sent or queued (reserved) in the last 60 seconds;
every other collector still gets its own block, so with fan-out off each node
is blocked by the decisions from its own signals. A fan-out block a peer never
got - dropped as `queue_full` or `role_changed`, or failed to send - releases
that peer's reservation, so the next trusted decision within the 60 seconds
delivers it. `Broadcast` keeps at most 64 per-collector entries per source;
one that would need more is remembered as a single entry for the source.
Local and fan-out blocks do not count toward the 64. A repeat `Broadcast`
within 60 seconds is sent only to collectors that connected or became
eligible since; once more than 64 of those have been added by `Broadcast`, it
is sent again to every collector not blocked locally or by fan-out within the
60 seconds. `WatchDecisions` publishes a source at most once per
scope (local, fan-out, broadcast) per 60 seconds, not once per collector,
and again every 60 seconds or so while blocks for it keep being sent: a
trusted fan-out after a local block is published, a second node's own local
block within the same 60 seconds is not.

Each peer has its own ordered queue of 256 commands, sent by one worker, so a
stalled peer does not delay the originating node and fan-out blocks reach
each peer in decision order. The ordering covers fan-out blocks only, not
the origin's own commands, rule sets or `Broadcast`, which take other paths
(the analyzer only fans out blocks today; unblocks would take the same
queue). A command that cannot be sent to a peer is dropped and counted in
`packetyeeter_scrub_command_fanout_dropped_total`: `reason="queue_full"` when
the peer's queue is full (the send watchdog closes a peer that stops reading
for 30 seconds), `reason="role_changed"` when the peer stopped being a
trusted scrub stream after the command was queued, `reason="peer_gone"` when
its stream ended with the command still queued. A `queue_full` or
`role_changed` drop releases the peer's dedup reservation.
`packetyeeter_scrub_command_fanout_total` counts fan-out sends the transport
accepted. A scrub node that connects after the block does not get it. Blocks
decided from host-mode collectors still go only to that collector.

The analyzer's evidence (rate limit, reputation, AI windows) is keyed by
source address, so signals from several nodes add up. The collectors' own
limits are per node: a source spread over N nodes gets up to N times the
UDP/ICMP rate limit through until the analyzer blocks it (only if it answered
a SYN cookie), and a flood signal
is only sent above 1000 pps per node, so a source below that on every node is
never reported.

In scrub mode a source enters the UDP/ICMP rate maps only once it sends more
than an eighth of the limit within about a second (at most 64 packets, so 12
ICMP and 64 UDP packets with the default limits), and again after a pause of one
to two seconds. Until then it is counted in
a fixed 8 MiB table, which keeps floods from random sources out of the LRU
maps. The limit itself counts from there, so a new or returning source may get
that many packets more through in its first second, and a flood signal for it misses
them (a one-second burst must exceed 1000 pps by as much to be reported). It is
never limited earlier than before. The maps hold 1M sources each in scrub mode
instead of 3M.

`xdp_scrub` skips the allowlist, `-policy`, block list and rule tables while
they are empty. The collector handles this for everything added through it.
Entries written straight into an empty map with `bpftool` only take effect at
the next check, up to a minute later. To make them count at once, also
run `bpftool map update id <config_map id> key 13 0 0 0 value 0 0 0 0`.

Labs on veth pairs: the veth receiving redirected frames needs GRO enabled
(`ethtool -K <peer> gro on`) on its peer, and locally generated test traffic
needs tx checksum offload disabled on the sender. `make e2e-scrub-test` sets
this up.

Throughput: measure on the target hardware before relying on a node; see
[docs/scrub-throughput.md](scrub-throughput.md) for the procedure and the veth
reference numbers (`make bench-scrub-veth`).

### Packets scrub mode refuses

Forwarding in XDP skips the kernel's own checks, so `xdp_scrub` makes these
itself, for traffic it would forward:

| Packet | Handling |
|---|---|
| Source in `0.0.0.0/8`, `127.0.0.0/8` or `224.0.0.0/4`, or `255.255.255.255` | Dropped (`malformed`) |
| Source `::`, `::1`, in `ff00::/8` or in `::ffff:0:0/96` | Dropped (`malformed`) |
| Source equal to the destination | Dropped (`malformed`) |
| IPv4 header longer than the frame | Dropped (`malformed`), also when sent to the node itself |
| IPv4 options | Filtered as usual, then forwarded by the kernel |

The allowlist, `PASS` rules and `monitor` policies do not exempt a packet from
the drops. With `-dry-run` a packet with such a source is logged and forwarded.
To check a node first, run it that way and watch
`packetyeeter_kernel_incidents_total{reason="malformed"}` and the logged sources.

The kernel decides what to do with source-routing options: set
`net.ipv4.conf.all.accept_source_route=0` on scrub nodes to drop them.

### Runtime rules

A controller pushes rules with the analyzer's `PushRules(RuleSet)` RPC, which
is refused unless the analyzer runs with `-enable-rule-api`, which requires
[`-control-client-names`](#control-plane-authorization). Each `RuleSet`
is the complete set for one `scope` (a controller identity); pushing an empty
set removes the scope's rules, and scopes never overwrite each other (rule
ids are sent as `<scope>/<id>`). The analyzer validates the set, checks that
all scopes together still fit the limits below, and sends every scrub
collector the complete set of all scopes as a replacement
(`COMMAND_SET_RULES` with `RuleSetDelta.replace`). It does this on every push,
when a collector (re)connects and once a minute, because a send is
not confirmed: a collector that rejected or missed a set converges within
a minute, and rules a restarted analyzer no longer knows are removed.
`UpdateRules` adds, replaces (by id) and removes single rules of one scope
without resending the others. It is atomic: with an unknown id to remove
(`NOT_FOUND`), an invalid rule or an exceeded limit, nothing changes. A
controller that keeps pushing complete sets overwrites such edits in its own
scope, so make manual edits in a scope of their own. `ListRules` returns the
unexpired rules, of all scopes or one, including those not sent while the
analyzer is not enforcing. Both need the same flags as `PushRules`.

`PushRulesAck.collectors` says how many scrub collectors were sent the set
within 10 seconds; it does not confirm they applied it. `GetScrubSettings`
(`yeetctl settings get`) shows each collector's active rule count and why it
rejected a set, and collectors export `packetyeeter_scrub_rules_active`. At most one send runs
per collector; pushes and resyncs made meanwhile are folded into one more send
of the then-current set. A collector that stops reading commands for 30
seconds has its stream closed by the analyzer
(`packetyeeter_collector_send_stalls_total`) and gets the full set again when
it reconnects. All scopes together must
also encode to at most 3 MiB. A rule is withdrawn from collectors 5 seconds
before its `expires_at`, so a collector whose clock runs slightly ahead does
not reject the whole set.

Rules live in the analyzer's memory: after a restart it would send scrub
collectors an empty set, clearing their rules until the controller pushes
again. With `-rule-state-dir DIR` the analyzer writes every accepted change to
`DIR/scrub-rules.json` (mode 0600, written atomically) and restores the
unexpired rules on start, before collectors connect. Restored rules are
checked like pushed ones; invalid or expired entries are skipped. A file that
cannot be opened or read as rule state is renamed to
`scrub-rules.json.corrupt-<time>`
and the analyzer starts without rules. Failures are logged and counted in
`packetyeeter_rule_state_errors_total{op}`. The file is as sensitive as the
rule API itself: keep the directory writable by the analyzer only.

While the analyzer is not enforcing (`-dry-run`, or the runtime kill switch),
only `PASS`, `COUNT_UNESTABLISHED` and `TUNE` rules are sent, and pulling the
kill switch withdraws the other rules collectors already hold. A `TUNE` rule
then cannot make a collector challenge more SYNs than it does by itself.

The gRPC listener is unauthenticated unless mTLS (`-tls-client-ca`) is
configured. With `-insecure-rule-api`, anyone who can then reach `-listen-addr`
can push rules. Without `-scrub-client-names`, any client that can connect and
announces itself as a scrub collector is sent the rules, also with mTLS. Run the analyzer with mTLS, `-control-client-names` and
`-scrub-client-names` (see [TLS and mTLS](#tls-and-mtls) and
[control-plane authorization](#control-plane-authorization)), or firewall the
listener to the controllers and collectors.

Scrub collectors announce their role when they connect; an analyzer older than
this release ignores the announcement, since it carries no IP. A rule matches
traffic for its `dst_prefix` on any combination of protocols, source and
destination port ranges, IP total length, TCP flags (`flags & mask ==
value`), fragment state and up to 8 source prefixes, and then:

- `DROP` drops the packet (logged as incident `rule_match`);
- `RATE_LIMIT` drops what exceeds `rate_pps` (one budget per rule shared by
  all CPUs; 100ms windows, 1s below 100 pps);
- `PASS` forwards it without the per-source checks (blocked IPs, `-policy`,
  rate limits, bad TCP flags);
- `DROP_UNESTABLISHED` and `COUNT_UNESTABLISHED` drop, or only count, TCP
  packets of no known connection (see
  [connection tracking](#connection-tracking)).

A fourth action, `TUNE`, decides nothing about a packet; see
[Options per destination](#options-per-destination).

Rules run before the per-source checks; the first matching rule by `priority`
(lower first, ties by `id`) decides, whatever the prefix lengths. `-dry-run`
counts and logs rule drops but forwards. A per-source `-policy` `monitor` entry
does not exempt a source from rules. Traffic to the node's own, multicast and
link-local addresses is never matched against rules.

#### Rule counters

Scrub collectors count exactly, without sampling, what each rule matches and
drops, in packets and bytes (IP total length, as in `pkt_len`). They send the
counters every `-fingerprint-interval` (every 10 s if that is 0) and after each
rule set from the analyzer. `yeetctl rules list -counters` shows the last ones,
`WatchDecisions` streams them.

One exception: with [`-scrub-connection-count-sample`](#cost-of-counting) the
counters of `COUNT_UNESTABLISHED` rules are scaled up from a sample, so they are
estimates, unless a `DROP_UNESTABLISHED` rule covers the same destination.

- *Matched* are the packets the rule decided about. A packet that an earlier rule
  decided is not among them, nor may be one from a blocked source if more than 4
  rules cover the destination, because the source is then checked first.
  `COUNT_UNESTABLISHED` rules match without deciding, so a packet they count can
  also be counted by a later rule.
- *Dropped* are the packets this rule dropped. For `RATE_LIMIT` that is what
  exceeded the limit. Packets that a later check drops, such as the per-source
  limits, are not included. With the collector's `-dry-run` the count stays 0 and
  the report has `dry_run` set.
- `TUNE` rules match nothing and have no counters. While the analyzer is not
  enforcing, collectors do not hold `DROP` and `RATE_LIMIT` rules, so these have
  none either.

A rule's counters go on when other rules change, or when only its `expires_at` or
`priority` does. If its destination, other conditions, action or rate change, they
start again at 0 with a new `since`, as they do when the collector restarts. A
second or more after a rule is gone or was changed, its last counts are sent once
with `removed` set. For a changed rule they arrive after the first report with the
new `since`, so a controller must tell counts apart by collector, scope, rule id
and `since`, and not take `removed` to mean that no rule has that id any more.
Last counts are lost if the connection to the analyzer breaks at that moment, if
the collector stays disconnected while more than 8192 rules go, or if a
controller is too slow for its buffer.

With [`-scrub-hw-predrop`](#drops-in-the-network-card) the counts include what the
network card dropped, which is always 2.5 seconds old, and `hardware_packets` says how
much that is. When a rule leaves the card, up to a second of its drops is missing.

Each collector counts for itself. `node` is its host name; `collector_id` changes
when it reconnects.

`ListRules` with `include_counters` returns about 100 bytes per rule and collector
on top of the rules. gRPC clients refuse more than 4 MiB unless told otherwise, so
with thousands of rules raise that limit (`grpc.MaxCallRecvMsgSize` in Go) or ask
for one `scope`. A collector is missing there while the last counters of all
collectors together would take more than 64 MiB.

The counters take 512 KiB of kernel memory per possible CPU, allocated at start in
scrub mode.

#### Rules and the allowlist

`DROP` and `DROP_UNESTABLISHED` rules also apply to allowlisted sources: a scrub
node cannot tell an allowlisted source from someone faking its address. The allowlist still skips
`RATE_LIMIT` rules and all per-source checks. If a `RATE_LIMIT` rule is the
first match, it decides as usual, so the packet is forwarded and later rules are
not consulted.

A broad `DROP` rule, such as one for all UDP to a destination, can therefore hit
your own monitoring, resolvers or peers. Narrow the rule, or put a `PASS` rule
with a lower `priority` value in front, with `src_prefixes` set to those sources
and as few protocols and ports as they need. Later fragments carry no ports, so sources
that send fragmented packets, such as resolvers with large answers, need a
second `PASS` rule for the same protocol with `fragment: true` and no ports.
Whoever fakes one of these addresses gets
through that `PASS` rule too, so also drop outside traffic that claims your own
prefixes at the edge routers.

Some packets hide their ports or protocol: fragments that split the TCP header,
IPv6 header chains that cannot be followed, and later IPv6 fragments whose
protocol sits behind more extension headers. From an allowlisted source these
are dropped if their visible fields match a `DROP` or `DROP_UNESTABLISHED`
rule. Other later fragments
carry no ports or flags, so as for any source a `DROP` rule on those does not
match them. Dropping the first fragment stops the packet, but not the bandwidth
of the rest, and the per-source limits do not apply to allowlisted sources: add
a `DROP` rule with `fragment: true` and no ports if that matters.

Before upgrading a node with an allowlist, review the active `DROP` rules. Rules
only reach nodes while the analyzer enforces, so to see what they would hit run
the collector, not the analyzer, with `-dry-run` and watch
`packetyeeter_kernel_incidents_total{reason="rule_match"}` and the logged
sources. The log shows one source per reason and interval, so an allowlisted
source can be missing from it.

`pkt_len` compares the larger of the length in the IP header and what the frame
holds, so a sender cannot pass a length rule by declaring a smaller packet.
Frames of the Ethernet minimum size may be padded, so there the declared length
counts.

Limits: 4096 rules per address family, 8 port ranges per direction, 8 source
prefixes, and 32 rules covering any one destination, plus 32 `TUNE` rules. A delta that breaks a
limit, or contains any invalid rule, is rejected whole and logged; the
previous rules stay active. The analyzer also refuses an IPv4-mapped
`dst_prefix` (`::ffff:192.0.2.0/120`), which would match nothing. `expires_at` is required; expired rules are removed
within a second. Rules live in memory only: after a collector restart they are
back once the analyzer resends them.

### Options per destination

A `TUNE` rule changes options of the scrub collectors for the traffic to one
`dst_prefix`, for example only while that prefix is attacked. The collector's
flags stay the defaults for everything else, and apply again once the rule is
removed or reaches its `expires_at`, which is required as for every rule.

| `tuning` field | Overrides | Use against |
|---|---|---|
| `handshake_min_syns` | `-scrub-handshake-min-syns` | SYN floods from random sources |
| `fingerprint_drop_sample` | `-fingerprint-drop-sample` | floods that a rule drops |
| `fingerprint_sample` | `-fingerprint-sample` | floods that are forwarded |
| `syn_cookie_mode` | `-scrub-syn-cookies`, or the `syn_cookie_mode` setting | spoofed SYN floods |

The first three are explained under [Sampling](#sampling), including what
they cost: the analyzer sees less of the attack on that prefix, and blocks slow
attackers later or not at all. `handshake_min_syns: 0` and a sample of `1`
record everything, also where the flags do not, except under
[`-scrub-connection-count-sample`](#cost-of-counting). Set both samples to `1` if the
collector runs with `-fingerprint-drop-sample`.

For a SYN flood on one address, with a `DROP` rule for its SYNs without TCP
options, which common clients do not send:

```json
{
  "scope": "attack-4711",
  "rules": [
    {
      "id": "lighter-recording",
      "dstPrefix": "192.0.2.10/32",
      "action": "RULE_ACTION_TUNE",
      "tuning": {
        "handshakeMinSyns": 24,
        "fingerprintDropSample": 16,
        "synCookieMode": "SYN_COOKIE_MODE_ON"
      },
      "expiresAt": "2026-12-28T18:00:00Z"
    },
    {
      "id": "small-syns",
      "dstPrefix": "192.0.2.10/32",
      "protocols": [6],
      "pktLen": {"from": 40, "to": 40},
      "tcpFlagsMask": 18,
      "tcpFlagsValue": 2,
      "action": "RULE_ACTION_DROP",
      "expiresAt": "2026-12-28T18:00:00Z"
    }
  ]
}
```

Push it with `yeetctl rules push`, and end it early with
`yeetctl rules remove -scope attack-4711 lighter-recording`.

- A `TUNE` rule takes `dst_prefix`, `priority` and `expires_at`, and no other
  condition. At least one field of `tuning` must be set.
- If several cover a destination, each option comes from the first rule by
  `priority` (then `id`) that sets it, whatever the prefix lengths.
- On a node that runs with `-scrub-handshake-min-syns`, a few open handshakes
  per source count as incomplete when a rule with `handshake_min_syns: 0` ends.
  Avoid small values other than 0 there during a flood: all destinations share
  the table that remembers busy sources.
- `syn_cookie_mode` changes only which destinations are challenged. Sources that
  answer there can then be
  [blocked](#blocks-need-proof-of-the-source-address), for all destinations. Style,
  threshold, cap and lifetime stay those of the node. A collector started with
  `-scrub-syn-cookies off` cannot challenge, and `AUTO` needs a threshold
  (`syn_cookie_syn_pps`) above 0. Otherwise the collector applies the rest of the
  rule and reports the problem in `yeetctl settings get`. Start it with `auto` and
  set the `syn_cookie_mode` setting to `OFF` to challenge only where rules ask.
- Collectors older than this release would reject the whole rule set, so the
  analyzer does not send them `TUNE` rules. `yeetctl settings get` marks them.
  An older analyzer refuses `TUNE` rules.
- A controller, an operator with `yeetctl`, or the analyzer itself can push
  `TUNE` rules. The analyzer does so only with `-auto-tune`, below.

#### Automatic `TUNE` rules

With `-auto-tune` the analyzer watches how much traffic the scrub collectors see
for each destination, and handles a flood without a controller. It is off by
default.

| `-auto-tune` | Effect while a destination is flooded |
|---|---|
| `off` | nothing |
| `log` | logs the rule it would push |
| `record` | pushes `handshake_min_syns: 24` for a SYN flood, `fingerprint_drop_sample: 16` for a flood that is mostly dropped already |
| `full` | as `record`, and `syn_cookie_mode: ON` for a SYN flood |

A SYN flood is `-auto-tune-syn-pps` SYNs per second to one address, a dropped
flood `-auto-tune-drop-pps` dropped packets per second, both `100000` by default
and summed over all scrub collectors. `0` ignores that kind. Start with `log` for
a few days: a busy address that reaches a threshold in normal use needs a higher
one. The analyzer checks every 10 seconds, on totals over the last
`-fingerprint-interval` of the collectors.

- Each rule covers one address and expires after 5 minutes. It is renewed while the
  rate stays above half the threshold.
- `record` and `full` require `-scrub-client-names`: other clients could otherwise
  report a flood that does not exist, to have less recorded for an address. They
  do not need `-enable-rule-api`; without it, the analyzer's log shows what a
  collector could not apply.
- Rules pushed by you or a controller win for every option they set (the last
  `priority`, 4294967295, is reserved and refused in `TUNE` rules), and always get
  their room: automatic rules that do not fit next to them are left out until there
  is room again. The scope `analyzer-auto` is reserved and shows in
  `yeetctl rules list`.
- With `-dry-run` or the kill switch, the analyzer only logs, and withdraws the
  automatic rules it had pushed.
- They never make a node record more: where its own flags are higher, those apply
  (`only_reduce` in the rule, which your rules can set too).
- `full` makes the scrub nodes answer SYNs, with the limits described under
  [SYN cookies](#syn-cookies) and only on nodes that did not start with
  `-scrub-syn-cookies off`.
- At most 64 addresses are tuned at once. A flood twice as large as the smallest of
  them takes its place, and a log line says when others are left out. A flood spread
  over a whole prefix, with little per address, is not detected; push a rule for
  the prefix instead.
- It needs collectors of this release with `-fingerprint-interval` above 0 and
  different host names. While a flood fills the fingerprint map, the totals are
  estimates, unless the collector runs with [`-fingerprint-exact-totals`](#fingerprints).
- `packetyeeter_auto_tune_destinations` shows how many destinations are tuned.

### Connection tracking

A spoofed ACK flood passes everything else a scrub node does: each source
sends little, and one ACK looks like any other. Whether it belongs to a
connection is what tells them apart. With `-scrub-connections N` (default
`0`, off) a collector can answer that for the destinations of rules with one
of two actions:

- `COUNT_UNESTABLISHED` learns the connections and counts packets that belong
  to none, without changing what happens to any packet.
- `DROP_UNESTABLISHED` does the same and drops those packets.

Without such a rule nothing is tracked and nothing is dropped. A rule must be
for protocol 6 alone and may narrow the match by ports and source prefixes
only. The opening SYN is never matched (use [SYN cookies](#syn-cookies)
against SYN floods). Packets of known connections are not let through by this:
they go on to the next rule and the per-source checks.

Like `DROP`, these actions also apply to
[allowlisted sources](#rules-and-the-allowlist), which a flood can fake. Their
connections are learned the same way, so one that was already open loses a
packet too. To exempt a source, put a `PASS` rule for it in front.

The node sees neither the server's replies nor how a connection began, so it
goes by the client's packets: two packets with the same addresses and ports
make a connection known if their sequence and acknowledgment numbers are both
within 16 MiB of each other. After an opening SYN only the sequence number is
compared, because a SYN carries no acknowledgment number. Random numbers match
by chance about once in 15,000 pairs, or once in 124 after a SYN, and a random
flood seldom repeats a 4-tuple at all. A RST never makes a connection known.
What that means for real clients:

- A connection opened while the rule is in force loses nothing: its SYN is
  the first packet, its ACK the second. That holds also when an earlier rule
  decides about the SYN, such as a rate limit.
- A connection that was already open loses its next packet and gets through
  with the retransmission. In the veth lab the request it happened to took
  about 0.2 s once (Linux's minimum retransmission timeout), more on paths
  with a longer round trip. No connection broke; see
  [scrub-throughput.md](scrub-throughput.md#connection-tracking).
- After some seconds of `COUNT_UNESTABLISHED` first, connections that sent two
  packets shortly after one another meanwhile lose nothing. With sampling or long
  pauses between packets many still do, see [how long to count](#cost-of-counting).
- For a connection that the protected host opens itself, the answering
  SYN-ACK is the first packet and passes when it is repeated, after about 1 s.
- A client that answers the server's SYN-ACK with a RST, because it has given
  up, is not known yet: the RST is dropped, and the server keeps the half-open
  connection until its own timeout.

One RST passes without a known connection: with [SYN cookies](#syn-cookies) in
the `oos` style, a client answers a challenge with a RST that carries the
cookie. So while the destination is being challenged, a RST from a source that
is not verified yet goes on to the cookie check if a SYN with the same
addresses and ports came in the last 64 s. As without these rules, the check
drops a RST with a valid cookie and forwards one with a wrong cookie, counted
as `event="invalid"` in `packetyeeter_scrub_syncookie_total`. There is no such
exception for a RST that the check does not judge: while no challenge is
active, with SYN set as well, in a fragment, behind IPv4 options or IPv6
extension headers, from an allowlisted source, before a later `PASS` rule, or
with `-dry-run`.

Memory is allocated at start: an LRU map of `N` known connections per address
family, and one table of single packets. With 262,144 that is about 82 MiB
together. `N` should be above the number of connections to the destinations
under attack at one time; an evicted connection is learned again like one that
was already open.

A flood never evicts known connections, but it overwrites the oldest single
packets. If the flood is so large that a first packet is gone before its
retransmission arrives (a round trip plus 0.2 s or more later), connections
that were already open and new ones with long round trips are cut off for as
long as it lasts. `-scrub-connection-flood-pps` (default `4000000`) is the
largest flood in packets per second on one node to be ready for: the table
holds at least one second of it, at 8 bytes per packet rounded up to a power
of two, and never fewer than `16 N` packets. For 20 Mpps that is 256 MiB. The
collector logs the size as `seen_packets`.

Cost: with the flag on, about 0.17 µs more per packet of a known connection,
and only for destinations with such a rule; dropping a flood packet costs less
than forwarding it over veth pairs, but more on a
[hardware NIC](scrub-throughput.md#connection-tracking). Measured on kernel 6.12. Its e2e tests also pass on 5.15 and, without SYN cookies, on 6.1.

Rollout: push `COUNT_UNESTABLISHED`, compare its
[counter](#rule-counters),
`packetyeeter_scrub_connection_packets_total{event="unestablished"}` or the
fingerprints with `unestablished` set with the size of the attack, then
replace the rule with `DROP_UNESTABLISHED`. These fingerprints are counted per
destination, without source network and port, which are random in such a flood.
How long to count is a trade-off, see [below](#cost-of-counting).

#### Cost of counting

Counting is the most expensive way to treat an ACK flood. Every packet is looked
up in two large tables, where a flood from random sources rarely hits the CPU
cache, and is then forwarded too. In a test without a network card, forwarding a
packet took about 160 ns, forwarding and counting it 600 ns, and
`DROP_UNESTABLISHED`, which does the same lookups and drops it, 360 ns. So on a
node near its limit, counting can make the card miss packets that dropping would
not.

How long to count:

- 20 to 30 s is enough to compare the numbers: two values of the metric at a
  scrape interval of 10 to 15 s, or two reports of fingerprints at the default
  `-fingerprint-interval` of 10 s. Without sampling, a connection that sent two
  packets in that time is known by then, unless the flood overwrote the first
  before the second came (see the next point).
- It is not enough for every slow connection, and neither is a minute with
  sampling. In a 7.6 Mpps flood counted for 60 s with
  `-scrub-connection-count-sample 16`, 616 of 900 connections that sent a request
  every 5 s still lost a packet when dropping began, and one of them got no answer
  for 30 s ([measurement](scrub-throughput.md#connection-tracking)). Two things
  decide whether a connection is learned in time:
  - Two of its packets must be judged. With sampling that takes many more than two,
    see below.
  - The first must still be remembered when the second is judged. That is the case
    for about `seen_packets` / (packets judged per second on the node), and for 64 s
    at most. `seen_packets` is in the collector's log, 4,194,304 with up to 262,144
    connections and the default `-scrub-connection-flood-pps`. In a 7.6 Mpps flood
    that is about 0.5 s without sampling and 9 s with 16. Opening SYNs and packets to
    destinations with a `DROP_UNESTABLISHED` rule are never sampled, so they shorten
    it. A connection whose packets are all clearly further apart is hardly ever
    learned, however long you count.
- What helps slow connections depends on their traffic:
  - Requests that are answered within that time: count every packet if the node can
    take it, for at least as long as the clients pause between requests. The request
    and the ACK for its answer are then enough.
  - Single packets further apart: counting every packet can make it worse, because
    packets are remembered for a shorter time. Only a larger table helps, from a
    `-scrub-connection-flood-pps` above the current `seen_packets`, at 8 bytes per
    packet.

  Set both flags before an attack. Changing them takes a restart of the collector,
  which forgets all connections.
- If the node cannot take it, a low sampling rate can be the better compromise. In
  a 7.6 Mpps flood counted for 60 s with `-scrub-connection-flood-pps 16000000`, a
  25G node lost 2.7 to 8.4% of clean packets while it counted all, and less than
  0.1% with a rate of 4 or 16. With 4, 11 to 26 of 300 connections with a request
  every 5 s lost a packet when dropping began, with 16 it was 156 to 165. With a
  request every 30 s, most lost one at either rate, and none when all packets were
  counted ([measurement](scrub-throughput.md#connection-tracking)).
- Connections that are not learned lose one packet when dropping begins, as long as
  the flood is below `-scrub-connection-flood-pps`. Above it some can be cut off
  while it lasts.
- If the node is losing packets, do not count, drop at once. Each connection that
  was open loses one packet and goes on after its retransmission, as long as the
  flood is below `-scrub-connection-flood-pps`.

`-scrub-connection-count-sample 16` (default `1` = off) makes counting cheaper.
Where the rules only count, the collector then judges one in 16 packets, picked at
random, and scales the counts up. In the same test, with fingerprints on, the time
per packet of a counted flood fell from about 600 to 340 ns, less than dropping
it took. On a 25G card, a flood that kept 8 cores 93 to 98% busy while counted
kept them 63 to 74% busy with 16. Rates are powers of two up to 1024; above 64
little is left to save.
With sampling:

- What happens to a packet does not change, and nothing is sampled for a
  destination whose list of rules has a `DROP_UNESTABLISHED` rule as well.
- More connections lose one packet when dropping starts, because they are learned
  after about 2 N of their packets on average instead of 2 (for fast transfers
  later still at a high N). Packets are picked at random, so even if the flood
  overwrites nothing, about 40% of the connections are still unknown after 2 N
  packets, 9% after 4 N and 2% after 6 N. A large flood makes that much worse: with
  16, one packet per second and the default table, about 30% are unknown after a
  minute (4 N) at 7.6 Mpps, by calculation.
- Opening SYNs are all remembered, so a connection opened while the rule counts
  loses nothing if its next packet comes soon after dropping starts. But until it
  is learned, the node only has its SYN: for 64 s at most, and less if a flood
  overwrites it, which takes about half a second at 7.6 Mpps with the default table
  once every packet is judged.
- The first judged packet of a connection that was already open counts as N
  `unestablished` ones, so clean traffic adds more to that number at first.
- The fingerprints leave out the packets that are not judged, and the judged ones
  stand for them. That holds whatever `-fingerprint-sample` or a `TUNE` rule says;
  the higher of the two rates applies. Counts of a few packets disappear or show
  up as N.

Collectors announce that they track connections. The analyzer sends these
rules to no others, because older collectors reject a set with an action they
do not know; `connection_collectors` in the responses of `PushRules` and
`UpdateRules` says how many were sent them, and `yeetctl rules push` and
`rules upsert` warn if that is not all.
Update the analyzer before pushing such rules: an older one refuses them.

Limits: an attacker that sends two matching packets for each forged
connection, or that repeats a fixed set of them, gets through, so this is
against floods of random or once-used packets. Later fragments carry no TCP
header and are not matched. Packets of one connection must reach the same
node; when ECMP moves it, the new node learns it like one already open.

### Built-in filter settings

With `-enable-rule-api` and
[`-control-client-names`](#control-plane-authorization), `GetScrubSettings` and `UpdateScrubSettings` read and
change the scrub collectors' built-in filters at runtime, without a restart.
A setting that is not overridden keeps the value of the collector's flags, so
nothing changes until a client sets something:

| Setting | Startup value | Notes |
|---|---|---|
| `udp_pps_per_source` | 2500 | UDP limit per source address. No flag. Above 0. |
| `icmp_pps_per_source` | 100 | ICMP and ICMPv6 limit per source address. No flag. Above 0. |
| `icmp6_error_pps_per_source` | 1000 | ICMPv6 errors (types 1-4) per source address. No flag. Above 0; they no longer share `icmp_pps_per_source` or ride its exemptions. |
| `udp_fragment_mode` | `-udp-frag-mode` | `RATE` or `DROP`. |
| `drop_bad_tcp_flags` | `true` | SYN+FIN, Xmas and NULL packets. No flag. |
| `slow_path_pps` | `-scrub-slow-path-pps` | `0` = unlimited. |
| `syn_cookie_mode`, `syn_cookie_style`, `syn_cookie_syn_pps`, `syn_cookie_total_syn_pps`, `syn_cookie_max_pps`, `syn_cookie_ttl_seconds` | `-scrub-syn-cookie*` | See [SYN cookies](#syn-cookies). |
| `allowlist` | `-allowlist` | Up to 1024 prefixes per address family. `DROP` rules still apply, see [Rules and the allowlist](#rules-and-the-allowlist). |
| `policy` | `-policy` | Source prefixes to `BLOCK` or `MONITOR`; up to 1024 per address family. |

- `UpdateScrubSettings` changes the settings present in `set` and stops
  overriding those named in `clear`. An invalid value rejects the whole
  request. `allowlist` and `policy` are replaced as a whole: include the flag's
  entries you want to keep, or monitoring hosts lose their exemption. An empty
  list removes every entry.
- An override lasts until it is cleared, unless the request has `expires_at`
  (`yeetctl settings update -expires-in 2h`). It applies to every field in
  `set`; setting a field again without one makes it permanent. Collectors
  return to their flags within about a minute of the expiry. One that cannot
  reach the analyzer keeps the override until it reconnects or restarts.
- `allowlist` and `policy` prefixes shorter than /8 (IPv4) or /16 (IPv6) are
  refused, because one typo there passes or blocks much of the Internet on
  every node. If you mean it, set both `allow_broad_prefixes` and `expires_at`
  (`-allow-broad-prefixes -expires-in 30m`).
- Overrides apply to every scrub collector; there are no per-node ones.
  Host-mode collectors ignore them. They are sent with the rules, so a
  collector that (re)connects gets them at once and one that missed them within
  a minute. A collector keeps its overrides while the analyzer is unreachable,
  and starts from its flags after a restart.
- With `-rule-state-dir` they are saved in `scrub-settings.json` next to the
  rules, with the same handling of unreadable files. A file with very short
  prefixes but without their expiry and `allow_broad_prefixes` entry is refused
  as a whole and moved aside. Without `-rule-state-dir`, an analyzer
  restart returns every collector to its flags. If saving fails, the change is
  live but a restart brings back the last saved state; `save_error` in the
  response of `UpdateScrubSettings` and `UpdateRules` says so, and `yeetctl`
  exits 1.
- While the analyzer is not enforcing (`-dry-run` or the kill switch), a
  collector applies an override only as far as it filters less than its flags:
  a higher limit, a check turned off, an added allowlist or monitor entry, a
  removed policy block. The kill switch does not turn off what the flags turned
  on, and it does **not** undo an override that lets more traffic through. To
  undo a wrong allowlist or policy, run
  `yeetctl settings update -clear allowlist,policy`.
- The overrides are sent like the rules: to every stream that announces itself
  as a scrub collector, or with `-scrub-client-names` only to the listed ones.
  An overridden allowlist tells which source addresses only `DROP` rules stop, so set
  that list.
- Each scrub collector reports its startup and effective settings, what it
  could not apply, its active rules and whether it runs with `-dry-run`.
  `GetScrubSettings` returns the last report per collector; one of an older
  release has none and ignores overrides. Reports are only displayed. `trusted`
  is false for a collector that is not on `-scrub-client-names`; any client
  could have sent its report. The analyzer drops reports over 512 KiB, or that
  would take all of them over 64 MiB, and limits how often it logs them.
- `packetyeeter_scrub_settings_overridden` and
  `packetyeeter_scrub_settings_failed` on the collectors count overrides in
  force and settings that failed.

`policy` also applies to traffic for the node itself. A `BLOCK` entry that
covers a management host, SSH client or BGP peer locks it out unless the
allowlist exempts it, so check both lists first. Collectors protect only the
analyzer: if the allowlist and policy together would block the address they
are connected to, they keep the current two lists and report an error. They also ignore a block
of that address from the analyzer. If a new allowlist only fits once the old
one is gone, the old exemptions are missing for a moment; if that update fails,
collectors restore both lists and report it. Behind a
load balancer or DNS name with several addresses, allowlist all of them. If a
node is cut off anyway, restarting the collector returns it to its flags.

Stricter values can drop legitimate traffic: large resolvers, NAT gateways and
VPN concentrators exceed low per-source limits. Try them on a scrub collector
with `-dry-run` first (it counts what it would drop), or set them while the
analyzer runs with `-dry-run`, look at `settings get`, and then enforce. Return
to the flags with `settings update -clear`.

What the API does not change:

- SYN cookies cannot be turned on in a collector started with
  `-scrub-syn-cookies off`: the program is then loaded without that code, so
  that it also loads on kernels before 6.0. The collector reports an error and
  applies the rest. To switch at runtime, start it with `auto` and set
  `syn_cookie_mode` to `OFF` until needed.
- The blocked sources the analyzer decides on are not listed or edited here
  (the maps hold up to millions). Follow them with `WatchDecisions`; to drop or
  pass a source yourself use a rule with `src_prefixes`, `policy` or
  `allowlist`.
- `-dry-run`, interfaces and map sizes are fixed at start.

### Decision stream for controllers

`WatchDecisions` is a server stream on the analyzer's gRPC listener for a
controller that steers traffic to scrub nodes. It is off unless the analyzer
runs with `-enable-watch-api`; otherwise calls fail with `PERMISSION_DENIED`.
At most `-watch-max-subscribers` (16) streams are served at once; more fail
with `RESOURCE_EXHAUSTED`.

Each `Decision` is one of:

- `command`: every `Command` the analyzer sends to collectors, once per
  decision however many collectors receive it. An event means that the
  analyzer is about to send the command, not that a collector received or
  applied it. Commands suppressed by `-dry-run`, by the enforcement
  kill switch, or as a duplicate block within the dedup window are not
  published. With `-dry-run` the stream carries no blocks.
  A changed rule set is not published while no scrub collector is connected,
  and leaves out the `UNESTABLISHED` rules unless a connected scrub collector
  tracks connections. If the sends then fail, it has been published anyway:
  collectors get the current set when they reconnect, and every minute, without
  another event. How many were sent it at once is in the response of the call
  that changed the rules (`collectors`, `connection_collectors`).
  Today the analyzer issues `BLOCK_IP` (not `BLOCK_CIDR`), unblock and
  allowlist commands.
- `campaign`: each campaign observation the campaign engine logs as
  `attack_campaign_observed`. `vector` and `observed_at` are always set.
  `protocol` (IP protocol number) and `dst_port_bucket` come from the
  campaign baseline and are `0`/empty when unknown; `dst_prefix` is the
  destination /24 (IPv4) or /64 (IPv6) for a single-subnet campaign and
  empty for cross-subnet and cross-collector rollups; `rate_pps` is the
  campaign's signal rate over its window, not a packet rate.
- `fingerprint`: each `SIGNAL_SCRUB_FINGERPRINT` from a scrub collector,
  passed through unchanged. Fingerprints are never scored and never touch
  reputation, also when the stream is disabled. `collector_id` is always
  replaced with the analyzer's id for the collector stream (`peer#n`), since
  the field is set by the client. Malformed fingerprints (`dst_ip` and
  `src_net` not both 4 or both 16 bytes, except that `src_net` may be empty for
  [all sources together](#fingerprints), buckets, protocol or port out of
  range, `interval_seconds` outside 1-3600) are dropped and counted in
  `packetyeeter_watch_invalid_fingerprints_total`.
- `rule_counters`: what each rule of a scrub collector matched and dropped since
  `since`, see [Rule counters](#rule-counters). With `removed` false it lists all
  rules the collector holds, and an unsent older report of the same collector is
  removed, so a slow controller gets only the latest. With `removed` true it
  has the last counts of rules that are gone or were changed. Reports with invalid
  timestamps, more dropped than matched or a rule listed twice are dropped. `collector_id` and `node` are set
  by the analyzer. Reports from collectors that are not sent rules
  (`-scrub-client-names`) are ignored.

Buffering and ordering: each subscriber has its own buffer of
`-watch-buffer-size` (10000) decisions. Publishing never waits for a
subscriber, so a slow controller cannot slow signal processing or command
delivery. When a subscriber's buffer is full, its oldest decision is dropped
and counted in `packetyeeter_watch_dropped_total`; other subscribers are
unaffected. New `rule_counters` are dropped too while 64 MiB of them wait. Each subscriber receives decisions in publish order, and all
subscribers see the same order. There is no replay: a controller sees only
what is published while it is connected, and on reconnect should rebuild its
view from new decisions.

The analyzer has no notion of a campaign ending. Withdrawing diversion is the
controller's decision, for example once fingerprint and decision rates for a
destination have stayed low for a while.

Security: the stream exposes attacker and target addresses and enforcement
decisions, and the gRPC listener is unauthenticated unless mTLS
(`-tls-client-ca`) is configured. Run the analyzer with mTLS and restrict
`WatchDecisions` with `-control-client-names` (see [TLS and mTLS](#tls-and-mtls)
and [control-plane authorization](#control-plane-authorization)), or enable it
only when `-listen-addr` is reachable from trusted networks alone.

### Sampling

Under a flood from random sources, most of the time `xdp_scrub` spends goes
into recording packets it will never see a second one of. These flags, all
off by default, record only a part of them. All but `-scrub-handshake-sample`
and `-scrub-connection-count-sample` can also be set for one destination at runtime, see
[Options per destination](#options-per-destination). None changes what the node itself
drops, but all of them give the analyzer less to detect attackers with.

- `-scrub-handshake-min-syns N` (up to 1000, default `0` = off) treats sources
  that send at most N SYNs per second as quiet and tracks only one in 16 of
  their handshakes. The reports for them are not scaled up. A source that
  answered a SYN cookie and leaves that few handshakes open therefore loses
  reputation up to 16 times slower and is blocked later or not at all, and
  per-ASN totals and campaign detection see less of an attack from many such
  sources. In return a SYN flood from random sources took 40 to 60% less program
  time in tests. Start with 24 if you need that. Above N a source is tracked in
  full for as long as it stays above; only the first N SYNs of a burst are
  mostly missed. Sources count in the fixed table of the [rate
  limiter](#scrub-mode), with 1M slots, so sources that share a slot are tracked
  sooner, and a flood of more than about 20M SYNs per second is tracked almost
  completely again. Keep N below a tenth of the analyzer's
  `-ddos-min-incomplete` (400 per 10 s by default, so 40), or attackers just
  above that threshold go unreported.
- `-fingerprint-drop-sample N` (default `1` = off) counts one in N dropped
  packets in the fingerprints, picked at random, and scales the counts up.
  Forwarded packets are still all counted. When `-fingerprint-sample` is higher,
  it applies to dropped packets too. Try 16 against floods that rules drop.
- `-scrub-handshake-sample N` (default `1` = off) tracks one in N TCP
  handshakes, picked by a keyed hash of addresses and ports, so a SYN and its
  ACK always agree. The reported counts are multiplied by N once a source has at
  least 4 sampled handshakes expiring in one `-poll-interval` (default `1s`);
  fewer are reported as they are, so that one lost ACK does not read as N.
  Sources leaving fewer than about 4N handshakes open per second are therefore
  under-reported. The analyzer's default `-ddos-min-incomplete 400` (per 10 s)
  means 40 per second, which N = 8 still sees; a higher N is cheaper but misses
  the slower sources above that threshold. Combined with
  `-scrub-handshake-min-syns`, that limit still means SYNs sent, not SYNs
  sampled.
- `-fingerprint-sample N` (default `1` = off) counts one in N packets, picked at
  random.
- `-scrub-connection-count-sample N` (default `1` = off) judges one in N packets
  where rules only count packets of no connection, see
  [cost of counting](#cost-of-counting).

Sampling rates are powers of two up to 1024. In sampled fingerprints, buckets of
a few packets disappear or show up as N; totals and busy buckets stay close
(about 1% off at 10,000 sampled packets).

Start with `-dry-run` and the values above, and compare the incomplete-handshake
signals and fingerprints with an unsampled node before raising them.

### Route cache

`xdp_scrub` asks the kernel for the route and the next hop's MAC address of
every packet it forwards. With `-scrub-route-cache` (off by default) each CPU
keeps the answers for up to 1024 destinations and reuses them until the current
67 ms interval ends. This saves the most for traffic to few destinations.

- Changes to routes, neighbours and MTUs, and turning forwarding off, take up
  to 67 ms to apply. A next hop that goes away keeps receiving traffic for
  that long.
- The cache is keyed by destination, TOS or traffic class, and ingress port, and
  one packet's route is used for all others that match. The collector does not
  check whether that is safe. Leave the flag off if routing depends on anything
  else:
  - `ip rule` entries that match the source, protocol or ports, including
    `blackhole` and `prohibit` rules: packets they should drop may be forwarded;
  - IPv6 routes with a source prefix (`ip -6 route add ... from ...`);
  - equal-cost next hops that keep state, such as firewalls, load balancers or
    servers sharing an address. Each CPU sends all traffic for a destination to
    one next hop per interval instead of choosing by flow, so an established
    connection can move to another one every 67 ms.
- Only successful lookups are kept. Packets for the kernel slow path, and
  packets larger than the route's MTU, are looked up every time.

### Drops in the network card

With `-scrub-hw-predrop` (off by default), simple `DROP` rules are also installed as
filters in the network card. The card then drops their packets before they cost CPU
time, for floods of more small packets than the cores can receive. XDP keeps every
rule, so whatever the card does not take is dropped there as before.

It needs an NVIDIA/Mellanox card (`mlx5_core`) as the outside port, and tc offload:

```bash
ethtool -K <outside> hw-tc-offload on
```

The kernel must be built with `CONFIG_MLX5_CLS_ACT`. **Debian 13 leaves it out** (seen
in its 6.12 kernels and in 7.3.11), so the flag has no use there; Ubuntu's 7.0 kernel
has it. `hw-tc-offload: on` proves nothing, because some cards also have it for another
feature. To check: `grep MLX5_CLS_ACT /boot/config-$(uname -r)`.

The collector does not turn the offload on by itself. Without it,
`packetyeeter_scrub_hw_up` is 0 and the log says why. The collector uses ingress
priority 1 of tc on the outside port and does nothing if someone else has filters
there. `-dry-run` installs none. From start to stop, one filter stays in the card that
drops nothing (`action pass`, for the address `0.0.0.0` and protocol 253), also without
any rule, unless the card was given up after errors. Without it, the card would switch
all received packets to another table whenever the first rule comes or the last one goes.
The log says when rules go into the card or leave it, and when the collector starts or
stops using it. When it stops, it also removes the `clsact` qdisc if
the same run added it and nobody has filters there. The port stops sending for a moment
then, as it does when the qdisc is added. After a crash the empty qdisc stays, which
does no harm: `tc qdisc del dev <outside> clsact` removes it with all filters in it, so
look for those first (`tc filter show dev <outside> ingress`, and `egress`).

Every rule that fits moves into the card, up to 64 filters a second and 1024 in all;
most rules need one. The senders of its packets are then unknown, also in small
attacks. To keep them, set `-scrub-hw-predrop-min-pps`, for example to `1000000`: a
rule then moves in once it drops that many packets/s, and back after a minute below
half of that. Set it too if your rules need more than 1024 filters, so that the busy
ones get the room.

Not every rule fits: `pkt_len`, an earlier rule that can match the same packets, or a
destination that contains the node's own addresses keep it in XDP. The card
leaves frames with a VLAN tag to XDP, so the flag is of no use for tagged traffic. See
[the design](scrub-hardware.md#which-rules) for the full list.

What changes for a rule in the card:

- **Counters stay complete.** The card's drops are included in
  `packetyeeter_scrub_packets_total{verdict="drop"}`,
  `packetyeeter_scrub_bytes_total{verdict="drop"}` and
  `packetyeeter_scrub_rule_matches_total{action="drop"}`, and shown on their own in
  `packetyeeter_scrub_hw_packets_total`. The [counters of each rule](#rule-counters)
  include them too, with the card's part in `hardware_packets`. They are
  always 2.5 seconds old, so that rates over a few seconds are right, except for the
  last count of a rule that ended, which has everything. So just after a rule has moved
  into the card its rate looks too low, and just after it has left, too high. Up to a
  second of drops is lost when a rule leaves the card.
- **Totals per destination** (`SIGNAL_SCRUB_DESTINATION`) include them for rules with a
  single address as `dst_prefix`, and `hardware_packets` says how many. They were
  dropped 2.5 seconds before the interval. For wider prefixes the card does not say
  which address was hit.
- **Fingerprints and incidents do not see them.** Senders, ports, sizes and TTLs of
  packets that the card drops are unknown. A controller must not take a missing
  fingerprint as the end of an attack.
- `-auto-tune` ignores them, since they cost the node nothing to record. An older analyzer
  counts them, so upgrade the analyzer before you set the flag.

If the collector is killed (`kill -9`, a crash, the OOM killer), the filters stay in
the card and **go on dropping**, unlike the XDP program. The next start removes them,
also without the flag. If the collector stays off, remove them by hand. Look first,
because the second command also removes filters of others with priority 1:

```bash
tc filter show dev <outside> ingress
tc filter del dev <outside> ingress pref 1
```

If the card does not let go of a filter, `packetyeeter_scrub_hw_stuck_filters` is above 0
and a rule change that the filter would overrule is refused with "does not let go of",
with everything else in that change. After a start, this can also be a filter of an
earlier run ("cannot tell" if the filters cannot be listed). 30 seconds after the first refusal, changes go
through again (an analyzer sends its rules every minute), but **the filter goes on dropping, also what a new rule lets pass**. If
it stays like this, restart the collector without the flag, which tries again to remove
all filters, and look whether any is left: `tc filter show dev <outside> ingress`.

To turn the feature off, restart the collector without the flag before
`ethtool -K <outside> hw-tc-offload off`, which is refused while filters are installed,
so for as long as the collector runs with it. For the same reason the card can't be
switched to `switchdev` mode or offload IPsec on that port meanwhile.

To try it, start with one node and a rule for an address you can flood, and compare
`packetyeeter_scrub_hw_packets_total` with what you send. To check what the card
holds: `tc -s filter show dev <outside> ingress`. Those counts move only about once a
second, so read them over a minute or more.

### Fingerprints

Scrub collectors summarise what they see per destination so a controller can
build edge filters. Every packet that reaches a verdict for redirected
traffic (forwarded, handed to the kernel, or dropped by a rule or per-source
check) is counted in XDP into a bucket keyed by destination address,
protocol, destination port (0 when not TCP/UDP or a later fragment), IP total
length bucket (0: <128, 1: <256, 2: <512, 3: <1024, 4: larger), TTL or hop
limit bucket (TTL / 32), source /24 (IPv4) or /48 (IPv6), and whether it was
dropped. Traffic to the node's own, multicast and link-local addresses, and
frames that cannot be parsed, are not counted. `dropped` is the filtering
verdict: in `-dry-run` nothing is dropped, and slow-path packets over
`-scrub-slow-path-pps` count as not dropped. Lengths are
matched and summed as for `pkt_len` in [Runtime rules](#runtime-rules).

Every `-fingerprint-interval` (default `10s`) the collector switches XDP to a
second set of maps, reads and clears the first, and sends the busiest
`-fingerprint-top` (default 32) buckets of each of the 256 busiest
destinations to the analyzer as `SIGNAL_SCRUB_FINGERPRINT`, one signal per
bucket with packets, bytes and the interval length. Fingerprints only enter a
free slot of the signal queue, never displacing detection signals, and are
skipped while the analyzer is disconnected. Before them it sends the packets,
drops and SYNs of each of those destinations in total
(`SIGNAL_SCRUB_DESTINATION`), which [`-auto-tune`](#automatic-tune-rules) uses.
`-fingerprint-interval 0` turns
fingerprinting off, including the per-packet work in XDP. Both flags only
apply in scrub mode.

With spoofed sources, every random source /24 is a new bucket, so a flood fills
the 65,536 buckets within the interval. Existing buckets keep counting, but by
default further new ones are not counted, and
`packetyeeter_scrub_fingerprint_overflow_total` rises. The top buckets then
reflect the traffic shapes seen first in the interval, and the totals per
destination are estimates.

With `-fingerprint-exact-totals` (off by default) every packet without a bucket
is counted once with less detail instead:

1. Without its source network, in one of 16,384 further buckets. These are sent
   like all others, with `src_net` empty. An analyzer older than the collector
   drops them as malformed, so upgrade the analyzer first. A controller on
   `WatchDecisions` must accept them too.
2. If the flood fills those too, for example with random destination ports, only
   per destination and verdict, for up to 16,384 of these. Such packets are in
   the totals of their destination but in no fingerprint, so the fingerprints of a
   destination can add up to less than its totals.

The totals then stay right, also with all sources and ports random (apart from the
error of [sampling](#sampling)). Packets are only lost, and counted in
`packetyeeter_scrub_fingerprint_overflow_total`, when a flood is spread over so
many destination addresses that they fill the last map as well. While that counter
rises, totals can be too low. Rarely, two fingerprints of one interval differ only
in packets and bytes. Add them up.

Cost: one hash lookup per packet (an insert for a new bucket), less with
[sampling](#sampling). The maps preallocate their per-CPU counters, about 2 MiB
per CPU in total (nothing with `-fingerprint-interval 0`).
`-fingerprint-exact-totals` takes 1 MiB per CPU more, and up to two more lookups
for packets counted with less detail: with random sources and ports 110
to 300 ns per packet on cloud VMs.

### SYN cookies

Without challenges a scrub node forwards every SYN that passes the per-source
checks, so a spoofed-source SYN flood reaches the server whole: each spoofed
source sends too little to trip a rate limit. `-scrub-syn-cookies` (default
`off`, needs Linux 6.0+) makes the node verify that a source receives packets
sent to its address before forwarding its SYNs.

Replies bypass the node, so it cannot proxy the handshake. Instead, `xdp_scrub`
answers a SYN from an unverified source itself with a SYN-ACK carrying a SYN
cookie (the kernel's, via `bpf_tcp_raw_gen_syncookie_ipv4/ipv6`) and does not
forward it. A spoofed source never sees that SYN-ACK. A real client answers
it; the node checks the cookie, records the source as verified for
`-scrub-syn-cookie-ttl` (default `10m`), and forwards the client's next SYN to
the server as usual. The node keeps no per-connection state, only the
verified sources.

`-scrub-syn-cookie-style` selects how the client answers:

- `oos` (default): the SYN-ACK acknowledges a sequence number the client never
  sent. TCP requires a client in SYN-SENT to answer that with a RST whose
  sequence number is the acknowledgment (RFC 9293, 3.10.7.3) and to keep
  waiting for its own SYN to be answered. The node finds the cookie in that
  RST, verifies the source and drops the RST; the client's SYN retransmission
  then passes. Linux clients retransmit within a few milliseconds of such an
  answer (connect took 4-5 ms instead of under 1 ms in the veth lab); macOS
  and Windows retransmit after their initial SYN timeout, about 1 s (Windows:
  1-3 s depending on version and `InitialRto`). Applications only see a slower
  connect. A stateful firewall in front of the client that drops
  out-of-window SYN-ACKs breaks this: the client never answers and every
  retransmission is challenged again. Linux conntrack (tested on 7.0, also
  with `ct state invalid drop`) lets them through.
- `reset`: the SYN-ACK is valid, so the client completes the handshake and
  its ACK carries the cookie. The server never saw that connection, so the
  node answers the ACK with a RST: the application sees its first connection
  fail (curl: "Couldn't connect to server") and has to reconnect; the
  reconnect passes. Waiting for a SYN retransmission does not work in this
  style, because the client considers itself connected and sends data, which
  the server would reset anyway. Use `reset` only where `oos` challenges get
  lost.

`-scrub-syn-cookies` selects which destinations are challenged. A `TUNE` rule can
choose differently for one prefix, see
[Options per destination](#options-per-destination).

- `on`: all of them.
- `auto`: a destination receiving more than `-scrub-syn-cookie-syn-pps`
  (default 10000) SYNs per second across all CPUs is challenged for 30 s,
  extended while its rate stays above. As with `-scrub-slow-path-pps`, the
  rate is split evenly over CPUs, so SYNs concentrated on one RX queue reach
  their share sooner; RSS spreads a random-source flood evenly. Destinations
  are hashed into 8192 slots, so an address sharing a slot with an attacked
  one is challenged too. A flood spread thinly over many destinations
  (carpet bombing) may stay below the threshold everywhere. For these, set
  `-scrub-syn-cookie-total-syn-pps` (default `0`, off): over this many SYNs per
  second to all destinations in `auto` together, IPv4 and IPv6, all of them are
  challenged for 30 s, extended while the total stays above. That includes
  destinations that are not attacked, so their new clients connect more slowly
  too (see below). SYNs to a destination that is challenged because of its own
  rate do not count, so a flood on a single address leaves the others alone.
  Set it well above the SYN rate of the whole node at its busiest and above
  `-scrub-syn-cookie-syn-pps`. It is split over CPUs in the same way: each CPU
  compares its own SYNs with an even share (of all CPUs the kernel may bring
  online, also those without an RX queue). A total above the threshold always
  puts at least one CPU over its share, so uneven load cannot hide a flood. It
  can only start challenges sooner, at the earliest at threshold / CPUs if one
  CPU gets all SYNs. So set the threshold above the SYN rate of the
  busiest CPU at peak times the number of CPUs. For
  prefixes that are attacked like this often, `on` in a `TUNE` rule is the
  alternative.

What is challenged: plain SYNs to forwarded destinations, after runtime rules
and the per-source checks. Allowlisted sources, sources matched by a `pass`
rule and verified sources are never challenged. While challenges are active,
SYNs the node cannot answer (IPv4 options, IPv6 extension headers,
fragments) are dropped. No other segment is ever dropped by this feature:
connections opened before challenges started keep working. In `oos` style
every RST, in `reset` style every bare ACK, from an unverified source to a
challenged destination is checked for a cookie; those without one are
forwarded.

Client-visible effects and caveats:

- Once per source and TTL, a connect takes one extra round trip plus the
  client's retransmission delay (`oos`), or fails once (`reset`).
- TCP Fast Open: data in a challenged SYN is not delivered; the client sends
  it again after the handshake.
- Sources are verified by address: one verified client verifies its whole
  NAT, and others can spoof a verified address until its TTL expires.
- Only verified sources can be
  [blocked on this node's evidence](#blocks-need-proof-of-the-source-address).
- Challenges leave by XDP_TX: the SYN-ACK goes back out of the outside port
  to the router the SYN came from, sourced from the protected address. The
  edge must accept and route such packets from the scrub node (no uRPF or ACL
  dropping them on that interface).
- With several nodes behind ECMP, a client's answer and retransmitted SYN
  share the 5-tuple of its first SYN and reach the same node; a connection on
  another port may hash to another node and be challenged there again.
- Cookies use the kernel's SYN cookie secret and expire after about two
  minutes. The cookie's low bits encode the MSS, so a few neighbouring values
  are also accepted for the same 4-tuple; guessing one blindly still takes
  millions of tries per 4-tuple.
- Challenged SYNs are not forwarded, so they never open incomplete-handshake
  entries; the flood shows up in `packetyeeter_scrub_syncookie_total` and, as
  drops, in fingerprints.

Challenge rate cap: every challenge is a SYN-ACK sent back out of the
outside port, so a spoofed SYN flood turns into an equal flood of SYN-ACKs
towards the spoofed sources. On cloud instances and metered or policed
transit that egress costs money or hits the provider's packet-rate limits.
`-scrub-syn-cookie-max-pps` (default `0`, unlimited) caps challenges per second
for the node as a whole: unlike `-scrub-slow-path-pps` the budget is shared by
all CPUs, so it holds however many RX queues the NIC has. Challenges are paced
with a burst of a tenth of a second's budget, so any one second carries at
most about 1.1 times the cap. A SYN from an unverified source over the cap is
dropped unanswered (not forwarded) and counted as `event="suppressed"`. The
tradeoff: while the cap is reached, real clients' SYNs are suppressed at the
same rate as spoofed ones (each SYN gets a challenge with a probability of
roughly cap / SYN rate), so new clients only get through when a retransmission
finds budget; already verified sources are unaffected. Size it from the
egress you can afford, well above the normal rate of new clients
(`event="challenge"` outside attacks). In `-dry-run`, would-be challenges over
the cap count as `suppressed` instead of `dry_run`.

Cost: SYNs and answer candidates take a few map lookups; a challenge rewrites
the received frame in place. The verified-source maps preallocate 262,144
entries per family (about 42 MiB together), plus 1 MiB for a summary of them and
128 KiB per possible CPU for the auto-mode rates. The summary tells for most
unverified sources that they are not in the maps, which saves a slow lookup per
SYN of a flood from random sources. It works for up to a few hundred thousand
sources verified per TTL, IPv4 and IPv6 together. Beyond that, for example when
one host answers from very many addresses of its IPv6 /64, a SYN costs about as
much as without the summary, but who is challenged stays the same. If the TTL is
raised at runtime, sources whose old TTL had already run out may be challenged
once more. With `-scrub-syn-cookies off` the verifier removes the
code and the maps shrink to one entry.

Rollout:

1. Run `-dry-run -scrub-syn-cookies auto` on one node. Nothing is answered or
   dropped, and the thresholds work as they will later. In
   `packetyeeter_scrub_syncookie_total`, watch `event="activated"`
   (`-scrub-syn-cookie-syn-pps`) and `event="activated_all"`
   (`-scrub-syn-cookie-total-syn-pps`): outside attacks neither should rise, or
   the threshold is below a normal peak. `event="dry_run"` counts the SYNs that
   would have been challenged (`suppressed` those over the challenge cap). It
   also counts clients that would have verified themselves, because without
   challenges nobody can answer. `challenge`, `valid` and `passed` stay 0.
2. Remove `-dry-run` on that node. `event="challenge"` now takes the place of
   `dry_run`. While challenges are active, `valid` shows clients that answer and
   `passed` their SYNs that are forwarded. If `challenge` rises without `valid`
   outside an attack, answers do not come back: check the caveats above.
   `activated` and `activated_all` mean the same as before.

Labs on veth pairs: a veth only delivers XDP_TX frames promptly when its peer
runs an XDP program; `make e2e-scrub-test` attaches one to the client side.

## Modern DDoS runbook

Use this workflow when campaign metrics or logs indicate a possible L3/L4 DDoS.
Campaign and carpet-bombing detections are observe-only aggregate signals; they
help operators understand blast radius and vector mix, but do not create block
commands on their own.

1. Confirm analyzer health and visibility. Check collector connectivity, signal
   queue pressure, `packetyeeter_active_attack_campaigns`, and recent
   `attack_campaign_observed` logs. If queues are dropping, treat the data as
   incomplete until backpressure is resolved.
2. Identify the dominant vector with
   `sum by (vector) (rate(packetyeeter_attack_campaign_detections_total[5m]))`.
   Interpret specific UDP labels as hints from existing port/protocol metadata:
   `dns_reflection`, `ntp_reflection`, `ssdp_reflection`, `cldap_reflection`,
   `memcached_reflection`, and `quic_initial_flood` are more specific than the
   fallback `udp_flood`.
3. Triage carpet-bombing breadth with
   `packetyeeter_carpet_bombing_detections_total{reason=...}` and the matching
   logs. Destination-subnet breadth usually points to distributed target
   selection; destination-port breadth may indicate service discovery or
   multi-service pressure; source breadth indicates distributed origin volume.
4. Compare the current campaign to adaptive service baselines. Ignore
   `enough_samples="false"` for enforcement decisions because the service key is
   still warming up. Once enough samples exist, use the p95 baseline multiplier
   and `packetyeeter_campaign_baseline_rate` to decide whether the campaign is
   unusual for that protocol/port bucket/vector.
5. Keep enforcement staged. Start or return to analyzer `-dry-run`, add or verify
   allowlists for health checks, trusted proxies, monitoring, and upstream
   providers, then canary enforcement on one collector before widening rollout.
6. Document the vector, affected services, baseline state, actions taken, and
   whether any block commands came from per-source detection paths rather than
   observe-only campaign aggregation.

## Prometheus example

An example scrape configuration is available in [`examples/prometheus-scrape.yml`](../examples/prometheus-scrape.yml). Adjust target hostnames and ports to match your deployment and keep scrape access on a trusted network.

Example alert rules for modern DDoS observations are available in
[`examples/prometheus-alerts.yml`](../examples/prometheus-alerts.yml).
