# Observability

PacketYeeter exposes Prometheus metrics from the collector and analyzer and emits
structured JSON logs for detection decisions. Modern DDoS campaign metrics are
analyzer-side observations: they summarize aggregate behavior for operators, but
do not send block commands by themselves.

## Logging schema (JSON)

Standard fields:

- `component`: `aidetection_engine`, `analyzer`, `collector`, `spoe_agent`, `ebpf`
- `event`: `ai_detection`, `block_command`, `rate_limit`, `threat_enrich`, `ja4db_hit`, `ml_override`, `attack_campaign_observed`
- `ip`, `dest_ip`, `dst_port`, `asn`, `ja4h`
- `confidence`, `ml_confidence`, `ml_category`, `ml_is_bot`
- `bot_category`, `verification`
- `reason`, `duration_secs`
- `signal_count`, `signal_breakdown`, `source_breakdown`
- optional: `collector_id`, `command_id`, `detection_id`, `campaign_id`

Campaign observation logs include low-cardinality aggregate fields such as
`vector`, `reason`, `dest_ips`, `dest_subnets`, `dest_ports`, `source_ips`,
`total_weight`, and `observe_only=true`. Baseline metadata may include
`baseline_service_key`, `baseline_protocol`, `baseline_dst_port_bucket`,
`baseline_current_rate`, `baseline_rate`, `baseline_effective_rate`,
`baseline_multiplier`, `baseline_samples`, `baseline_enough_samples`, and
`baseline_anomalous`.

### Per-request log throttling

The analyzer writes these per-request lines at most once per source IP every
30 seconds, for each message separately:

- `Browser exact JA4 match: rewarded reputation, skipping bot detection`
  (`event=browser_exact_ja4_match`)
- `Known bot fingerprint detected`
- `Verified AI crawler allowed` and `Verified bot allowed`
- `AI crawler impersonation detected` and `Bot impersonation detected`

Each message tracks at most 20000 IPs. When that table is full of IPs logged in
the last 30 seconds, the analyzer writes the line for new IPs at most one time
per second for each message. Thus these lines never stop, and their total rate
stays bounded. The throttle applies
only to the log line. Reputation changes, signals, and metrics such as
`packetyeeter_ja4db_known_bots_total` and the bot verification counters still
count every request.

Set `PACKETYEETER_JA4DB_LOG_EXACT` to any non-empty value to log every exact
JA4DB match (`JA4DB exact match`). The analyzer reads it one time at startup.

## Metric catalog

### DDoS campaign metrics

| Metric | Type | Labels | Meaning |
| :--- | :--- | :--- | :--- |
| `packetyeeter_attack_campaign_detections_total` | counter | `vector`, `reason` | Aggregate attack campaigns observed by the analyzer. |
| `packetyeeter_active_attack_campaigns` | gauge | none | Active campaign keys in the current analyzer aggregation window. |
| `packetyeeter_carpet_bombing_detections_total` | counter | `vector`, `reason` | Campaigns broad enough across destinations, subnets, ports, or sources to be treated as carpet-bombing observations. |
| `packetyeeter_campaign_baseline_multiplier` | histogram | `vector`, `protocol`, `dst_port_bucket`, `enough_samples` | Observed campaign signal rate divided by the adaptive EWMA service baseline. |
| `packetyeeter_campaign_baseline_rate` | gauge | `vector`, `protocol`, `dst_port_bucket`, `enough_samples` | Adaptive EWMA campaign signal baseline rate for a service key. |

Known low-cardinality UDP and DDoS vectors are `dns_reflection`,
`ntp_reflection`, `ssdp_reflection`, `cldap_reflection`,
`memcached_reflection`, `quic_initial_flood`, `udp_flood`, `syn_flood`,
`icmp_flood`, and `bad_flags`. The fallback `udp_flood` means the analyzer did
not have enough port/protocol metadata to classify a more specific UDP vector.

Campaign reasons are intentionally aggregate and bounded, for example
destination breadth, destination subnet breadth, destination port breadth,
source breadth, and total campaign weight. Do not add per-IP, per-subnet, JA4,
or user-agent labels to shared dashboards or default alerting.

Internally, the analyzer groups signals into a specific-subnet campaign
(vector/source/collector/destination-subnet) plus two low-cardinality
aggregate rollups: a per-collector cross-subnet rollup and a fully
cross-collector rollup. The cross-collector rollup exists so an attacker
that spreads traffic across many collectors (in addition to, or instead of,
many destination subnets) cannot evade aggregation by varying
`collector_id` alone. The weak-source-breadth ("many weak source IPs")
check runs independently of the destination-breadth checks and applies to
both the specific campaign and the aggregate rollups, so a combined
attack - many weak source IPs *and* many destination subnets/collectors,
each individually under its own threshold - is still caught. An aggregate
rollup only reports a detection when it captures breadth its narrower scope
does not already have (e.g. more than one destination subnet, or more than
one collector), so the same underlying signals are never double-counted
across the specific campaign and its aggregates.

Campaign/carpet-bombing detections feed the same reputation system as
regular (non-campaign) detections: their confidence is computed from the
campaign's own evidence (signal volume, destination/source breadth relative
to configured thresholds, source/collector/vector diversity, and adaptive
baseline anomaly) and blended with the ML model via `blendMLConfidence`
when one is configured, exactly like the non-campaign detection path -
there is no hardcoded confidence value. The resulting confidence also drives
a reputation penalty for the campaign's representative sample IP and ASN,
scaled by a bounded severity multiplier (how far the campaign exceeds its
breadth thresholds, capped at 5x). To avoid a per-source-IP hot loop under
carpet bombing (which can involve thousands of weak sources in a single
detection cycle), only the representative sample IP/ASN is penalized per
detection - not every contributing source IP - mirroring the single
`Penalize`/`PenalizeASN` calls used by the non-campaign path. This does not
change `WouldBlock` semantics: campaign detections remain observe-only
(`observe_only=true`, `enforcement_scope="none"`) exactly as before; only the
confidence/reputation *scoring* is now consistent with regular detections.

### Baseline rate-of-change guardrail

The adaptive per-service EWMA baseline (`CampaignBaselineConfig`) accepts a
`MaxGrowthPerObservation` cap (default `1.5`, i.e. at most a 50% increase per
observation) on how fast the learned baseline itself may rise. This mitigates
slow-ramp "baseline poisoning" attacks that increase traffic gradually
(e.g. ramping up every window while staying under the anomaly multiplier
relative to the *previous* baseline) in an attempt to drag the baseline up
to normalize the attack's own traffic. The cap only limits upward movement of
the baseline; it does not affect how quickly the baseline can fall back down,
and it does not change how a sudden spike against an already-established
baseline is detected (that comparison always uses the pre-update baseline).

**Known limitation**: the cap bounds how fast the baseline can move per
observation window, not in absolute time - a sustained legitimate traffic
increase can still take several observation cycles to be reflected in the
baseline, and a sufficiently slow multi-day ramp that stays within the
per-observation growth cap could still eventually poison the baseline. This
is a deliberate, simple mitigation (not a full changepoint/CUSUM detector);
operators with unusually fast-growing legitimate traffic should tune
`MaxGrowthPerObservation` (or set it to `1` to restore the pre-fix unbounded
behavior) alongside `Tau` and `AnomalyMultiplier`.

### Existing detection and enforcement metrics

- **Blocks and detections**: `packetyeeter_*_blocks_total`,
  `packetyeeter_*_detections_total`,
  `packetyeeter_tcp_syn_flood_blocks_total`,
  `packetyeeter_tcp_bad_flags_blocks_total`.
- **Rate limiting**: `packetyeeter_rate_limit_*`,
  `packetyeeter_rate_limit_currently_blocked_*`. The `currently_blocked`
  gauges count distinct IPs/ASNs rate-limited in the last 60 s (expiry is
  swept once per second, so they can lag by up to 1 s) and saturate at
  100,000 each: a flood beyond that many sources reads as 100,000.
- **HTTP**: `packetyeeter_http_requests_per_second_by_*`,
  `packetyeeter_http_path_signals_total`,
  `packetyeeter_http_path_entropy_by_ip`.
- **SPOE**: `packetyeeter_spoe_queue_depth`,
  `packetyeeter_spoe_queue_drops_total`,
  `packetyeeter_spoe_anomaly_total`, `packetyeeter_proxy_lag_max_ms`.
- **ML/Bot/JA4DB**: `packetyeeter_ml_*`,
  `packetyeeter_bot_detections_by_category_total`,
  `packetyeeter_bot_verification_*`, `packetyeeter_ja4db_*`.
  `packetyeeter_ml_no_verdict_total` counts ONNX predictions skipped because
  the input cannot be built for the model feature layout (for example, a 116
  or 126-feature model with no event history). In the AI engine, the
  deterministic rules then decide alone. At the reputation-block gate, the
  block is vetoed and `packetyeeter_ml_blocks_overridden_total` increments.
- **Bot verification pool**: DNS verification of claimed crawlers runs off the
  signal stream (see `docs/operations.md#bot-verification`).
  `packetyeeter_bot_verification_queue_depth` is the number of lookups waiting
  for a worker. `packetyeeter_bot_verification_queue_drops_total{reason}`
  counts lookups not started: `queue_full` (still pending within the IP's
  window, retried on its next request) and `pending_full` (treated as
  unverified). `packetyeeter_bot_verification_cache_evictions_total{pool}`
  counts verdicts evicted to make room (`verified`, `unverified`).
  `packetyeeter_bot_verification_pending_total{bot_type}` counts requests
  handled as pending (crawler heuristics skipped); `bot_type` is one of the
  seven DNS-verified crawler types.
- **AI engine**: `packetyeeter_ai_signals_by_*`,
  `packetyeeter_ai_engine_signal_ingress_by_type_total`,
  `packetyeeter_ai_engine_queue_depth_by_shard`,
  `packetyeeter_ai_engine_queue_drops_by_shard_total`,
  `packetyeeter_ai_signal_processing_latency_by_shard_seconds`,
  `packetyeeter_ai_signal_ewma_by_*`,
  `packetyeeter_ai_state_entries`,
  `packetyeeter_ai_confidence_threshold`,
  `packetyeeter_ai_detections_action_total`,
  `packetyeeter_ai_detection_confidence_bucket`,
  `packetyeeter_ai_blocks_by_signal_total`.

`packetyeeter_ai_state_entries{component=...}` reports bounded in-memory state
for components such as behavioral profiles, EWMA baselines, event histories,
latest detections, and compact detection history. The `component` label is a
fixed low-cardinality set and is safe for default dashboards and alerts.

The AI-engine shard metrics use the fixed worker-shard number as their only
label. Compare ingress by signal type with per-shard depth, drops, and latency
to distinguish aggregate overload from hash-skew or hot-entity head-of-line
blocking without enabling high-cardinality IP metrics.

- **Entropy and patterns**: `packetyeeter_payload_entropy_*`,
  `packetyeeter_pattern_tracker_profiles`,
  `packetyeeter_pattern_detections_total`.
- **ASN baseline**: `packetyeeter_latency_ewma_by_asn_ms`,
  `packetyeeter_asn_*`.

### Runtime rule distribution

Analyzer-side, for the rule API:

- `packetyeeter_rules_desired{scope}` (gauge): rules currently pushed by each
  scope (expired rules drop out).
- `packetyeeter_auto_tune_destinations{reason}` (gauge): destinations over an
  [`-auto-tune`](operations.md#automatic-tune-rules) threshold, by `syn_flood` or
  `dropped_flood`; one can count as both. Also set in `log` mode and without
  enforcement, when no rules are pushed.
- `packetyeeter_auto_tune_pushes_total{result}` (counter): changes to the automatic
  rules that were `sent`, and checks (every 10 seconds) in which some were `rejected`
  because they do not fit next to the pushed rules.
- `packetyeeter_rule_state_errors_total{op}` (counter): failures saving
  (`op="save"`) or restoring (`op="load"`) persisted rules or scrub filter
  settings with `-rule-state-dir`. A save failure means the current ones will
  not survive a restart.
- `packetyeeter_rule_deltas_sent_total` (counter): complete rule sets sent to
  scrub collectors (on each change, on connect and once a minute). Compare with
  the collectors' `packetyeeter_scrub_rules_active` to confirm they converged.
- `packetyeeter_scrub_command_fanout_total` (counter): fan-out commands
  successfully sent to scrub collectors other than the originating one, one
  per extra collector: a block fanned out with three trusted scrub collectors
  connected adds 2. Counts transport acceptance, not enforcement. Only blocks
  are fanned out today; unblocks would be counted the same way. Zero without
  `-scrub-client-names` (see [scrub mode](operations.md#scrub-mode)).
- `packetyeeter_scrub_command_fanout_dropped_total{reason}` (counter): fan-out
  commands not sent to a scrub collector. `reason="queue_full"`: its
  256-command outbound queue was full, i.e. that collector is not reading;
  any increase means that node missed a block (its dedup reservation is
  released, so the next trusted decision for the source within 60 seconds is
  queued again). `reason="role_changed"`: it stopped being a trusted scrub
  collector after the command was queued (also released).
  `reason="peer_gone"`: its stream ended (disconnect, stall timeout or
  analyzer shutdown) with the command still queued, or the command was
  queued after the stream ended. The `reason` label is new (the
  counter had no labels before): plain selectors still match, now one series
  per reason, so alerts or panels that expect a single series should use
  `sum(...)` or `by (reason)`.
- `packetyeeter_scrub_shared_only_blocks_skipped_total{kind}` (counter):
  rate-limit (`kind="rate_limit"`) or reputation (`kind="reputation"`) blocks
  not sent to a trusted scrub collector because only the shared state, not
  the trusted-only state, crossed the threshold. The signal is still
  analyzed; a skipped rate-limit trip is not counted in
  `packetyeeter_rate_limit_exceeded_total` or the currently-blocked gauges. A
  steady rise means collectors outside `-scrub-client-names` are driving a
  source the scrub nodes see little of. Zero without `-scrub-client-names`.
- `packetyeeter_scrub_unproven_signals_total{type}` (counter): signals from
  scrub collectors about a source that had not answered their SYN cookie, by
  signal type (`other` for types this version does not know). They count in
  metrics and campaigns but never lead to a block; see
  [Blocks need proof of the source address](operations.md#blocks-need-proof-of-the-source-address).
- `packetyeeter_scrub_unproven_blocks_withheld_total` (counter): how many of those
  signals would have tripped the analyzer's rate limit and blocked their
  source. Counts signals, not sources, and also counts in `-dry-run`. A spoofed
  flood raises it too, so a rise does not mean that real attackers get
  through. Would-be reputation and AI blocks are not estimated.
- `packetyeeter_scrub_evidence_entries` (gauge): only with
  `-scrub-broadcast-requires-trusted-evidence`; sources a trusted scrub
  collector reported, with proof of the address, in the last 10 minutes, which admit `Broadcast` blocks
  to trusted scrub collectors. Capped at 200000. Zero without the flag.
- `packetyeeter_scrub_evidence_evictions_total` (counter): only with
  `-scrub-broadcast-requires-trusted-evidence`; entries evicted from that set
  at the cap before their 10 minutes ran out. A source evicted this way is
  not `Broadcast` to scrub nodes until they report it again. Zero without the
  flag.
- `packetyeeter_collector_send_stalls_total` (counter): collector streams the
  analyzer closed because a command send (rules or blocks) blocked for 30
  seconds: the collector stopped reading. It reconnects and is resynced.

### Runtime enforcement kill switch

- `packetyeeter_enforcement_stopped` (gauge): `1` after `POST
  /api/enforcement/stop` has been used. This is analyzer-wide - it covers every
  detector, not one of them. Worth alerting on, because it is one-way and
  survives until a restart: an unnoticed kill switch means the fleet has been
  silently detect-only, possibly for days.
- `packetyeeter_enforcement_suppressed_commands_total` (counter): enforcing
  commands not issued because of it. Read alongside the gauge to see how much
  enforcement is being withheld; relieving commands (unblock, allowlist) are not
  counted here because they are never suppressed.

### Decision stream (`WatchDecisions`)

All but the invalid-fingerprint counter stay at zero unless the analyzer runs
with `-enable-watch-api`.

- `packetyeeter_watch_subscribers` (gauge): connected subscribers.
- `packetyeeter_watch_published_total{kind}` (counter): decisions published,
  once per decision whether or not anyone is subscribed. `kind` is `command`,
  `campaign`, `fingerprint` or `rule_counters`.
- `packetyeeter_watch_dropped_total` (counter): decisions dropped, oldest
  first, because a subscriber's buffer was full. Any increase means a
  controller is missing decisions; it is summed over subscribers.
- `packetyeeter_watch_invalid_fingerprints_total` (counter): malformed
  `SIGNAL_SCRUB_FINGERPRINT` signals dropped. Non-zero points to a collector
  version mismatch or a misbehaving peer on the signal plane.

### Sustained-download metrics

Detection inputs, kept separate from the detection outcome so "the counters are
not being read" is distinguishable from "nothing crossed a threshold":

- `packetyeeter_egress_volume_signals_total` (counter): egress volume signals
  emitted by a collector running `-egress-accounting`.
- `packetyeeter_egress_bytes_reported_total` (counter): bytes those signals
  carried. Flat while requests are flowing means egress accounting is off, and
  only the breadth/shape path can fire.

Both are incremented by the collector process, so scrape them from the
**collector's** `-metrics-addr` (default `:2112`), not the analyzer's. The
analyzer registers the same names and will report a constant `0` for them.

Detection outcome:

- `packetyeeter_sustained_decisions_total{path,outcome}` (counter). `path` is
  `volume`, `shape`, `volume+shape`, or `hold`; `outcome` is `would_block` or
  `blocked`. Because the labels are identical in detect-only and enforcing mode,
  a deployment can be tuned from the same series it will later enforce on -
  compare the `would_block` rate before enabling `-sustained-enforce` against
  the `blocked` rate after.
- `packetyeeter_sustained_tracked_clients` (gauge).
- `packetyeeter_sustained_held_clients` (gauge): clients kept selected by the
  enforcement hold rather than a current threshold crossing. Expected to be
  nonzero while enforcing, because blocking removes the byte evidence that
  selected the client. A monotonically growing value means blocked clients are
  not backing off.
Capacity and tuning:

- `packetyeeter_sustained_client_evictions_total` (counter) is a **capacity**
  signal, not a detection one. Growing means more clients share the window than
  `-sustained-max-clients` allows, so detection is being applied to an arbitrary
  subset of them. Raise the ceiling before trusting a low decision rate.
- `packetyeeter_sustained_reputation_deferrals_total` (counter): evaluations
  where a verified good-reputation client cleared the base thresholds but sat
  under the reputation-raised ones. A high steady rate means
  `-sustained-reputation-factor` is doing real work and is worth reviewing
  against `/api/sustained`.

All labels here are fixed low-cardinality sets. No per-IP series is emitted;
per-client detail lives on the inspector's `/api/sustained` endpoint instead.

## Query and panel guidance

- Counters: use `rate()` in Prometheus or
  `non_negative_derivative(max("counter"),1s)` in Influx.
- Gauges: use instant queries or `max()` over a short range. For top-k views,
  use `topk()` in Prometheus and grouped tables in Influx.
- Histograms: use `histogram_quantile()` over `rate(<metric>_bucket[5m])`.
- `enough_samples="false"` on `packetyeeter_campaign_baseline_multiplier` is
  warmup context, not attack evidence.
- The analyzer flag `--ai-confidence-threshold` (default `0.7`) controls AI
  blocking threshold and appears in log reasons.

Suggested campaign-level Grafana panels:

| Panel | PromQL |
| :--- | :--- |
| Campaign observations by vector | `sum by (vector) (rate(packetyeeter_attack_campaign_detections_total[5m]))` |
| Carpet-bombing observations by vector and reason | `sum by (vector, reason) (rate(packetyeeter_carpet_bombing_detections_total[5m]))` |
| Active campaigns | `packetyeeter_active_attack_campaigns` |
| Baseline multiplier p95 | `histogram_quantile(0.95, sum by (le, vector, protocol, dst_port_bucket, enough_samples) (rate(packetyeeter_campaign_baseline_multiplier_bucket[15m])))` |
| Baseline rate by service key | `packetyeeter_campaign_baseline_rate` |

The checked-in dashboards cover every metric registered in `pkg/metrics` plus
the reputation gauges, so a metric added to the code without a matching panel
shows up as a coverage gap:

| Dashboard | Scope |
| :--- | :--- |
| `grafana-dashboard.json` | Full detail: protection, AI/ML, baselines, campaigns, sustained download, enforcement safety, queue backpressure. |
| `grafana-dashboard.influx.json` | Condensed operator overview. |

The campaign panels above ship in `grafana-dashboard.json` under the
*Attack Campaigns & Carpet Bombing* row. Panels backed by per-IP, per-JA4H, or
per-user-agent series stay empty unless the analyzer runs with
`-enable-high-cardinality-metrics`, and they aggregate those labels away so the
shared dashboards never render a client address.

Both files use the classic (schema V1) dashboard format, which Grafana 12 still
accepts. If your Grafana runs with the experimental `dashboardNewLayouts`
toggle, import fails with `Annotations is not an array` because the V2 save-model
transform rejects the V1 `annotations.list` object. Import with that toggle
disabled; the dashboards are deliberately not shipped in schema V2, since V2
dashboards cannot be viewed at all without the toggle.

## Alerts and scrape config

See `../examples/prometheus-scrape.yml` for a minimal Prometheus scrape config
and `../examples/prometheus-alerts.yml` for example campaign, carpet-bombing,
baseline, and queue-pressure alert rules. Tune alert thresholds against local
traffic before paging operators.

Metrics endpoints and the inspector are unauthenticated. Bind them to loopback
or trusted management networks, or protect them with firewall/VPN controls.

## Scrub-mode metrics

Exported by collectors running `-mode scrub`, read from the kernel at scrape
time:

- `packetyeeter_scrub_packets_total{verdict,family}` and
  `packetyeeter_scrub_bytes_total{verdict,family}` (counters): `verdict` is
  `forward` (XDP redirect), `drop`, `slow_path` (handed to the kernel) or
  `local` (the node's own, multicast or link-local traffic); `family` is
  `ipv4`, `ipv6` or `other`. `drop` includes blocked or policy-matched traffic
  to the node's own addresses, slow-path packets over `-scrub-slow-path-pps`,
  and the rare frames the redirect itself rejects. Bytes are those of the frame,
  with its Ethernet header, in XDP and for drops in the network card alike; rule
  counters and fingerprints count from the IP header on. In XDP they count only the
  linear part of each frame (multi-buffer/jumbo frames are undercounted, because the
  helper that would include fragments needs Linux 5.18).
- `packetyeeter_scrub_slow_path_total{reason}` (counter): why packets took the
  kernel path: `no_neigh`, `ttl`, `mtu`, `fib_fail`, `egress_other` (route out
  of a port other than the inside port), `vlan`, `malformed` (monitor mode
  only), `not_fwded` (the kernel will not forward it: forwarding is disabled on
  the outside port, or the destination is a local address not yet synced),
  `ip_options` (IPv4 header with options, also in VLAN-tagged frames). A
  steady `no_neigh` or `egress_other` rate means traffic is not being forwarded
  in XDP; a steady `not_fwded` rate means transit traffic is being blackholed,
  usually because IPv6 forwarding is off. Packets are counted here even when
  the slow-path limit then drops them.
- `packetyeeter_scrub_slow_path_limited_total` (counter): slow-path packets over
  `-scrub-slow-path-pps`, dropped (passed in monitor mode). A rising rate means
  a flood targets the slow path, or the cap is below the normal slow-path rate
  and is delaying neighbour resolution and ICMP errors.
- `packetyeeter_scrub_ttl_expired_total` (counter): packets arriving with TTL or
  hop limit <= 1; an alias of `packetyeeter_scrub_slow_path_total{reason="ttl"}`,
  kept for dashboards. A rising rate indicates a routing loop.
- `packetyeeter_scrub_ready` (gauge): 1 while `/readyz` returns 200. The
  analyzer stream is only part of it with `-readyz-analyzer-grace` > 0.
- `packetyeeter_scrub_analyzer_stream_up` (gauge): 1 while the analyzer stream
  is connected and has delivered its rule set (an empty set counts). A stream
  that is open but has not sent rules yet counts as down. 0 means the node is
  degraded: it keeps filtering but gets no new rules or blocks.
- `packetyeeter_scrub_analyzer_stream_down_seconds` (gauge): how long the
  stream has been down (since start-up if no stream has delivered rules yet),
  0 while up. Only the loss of a stream that delivered rules restarts it; a
  stream that ends before sending rules (e.g. an analyzer at collector
  capacity accepts and drops it at once) does not end the outage, so the count
  goes on from the previous loss.
- `packetyeeter_scrub_rule_matches_total{action}` (counter): packets matching a
  runtime rule, by its action (`drop`, `rate_limit`, `pass`,
  `drop_unestablished`, `count_unestablished`; the last is an estimate with
  `-scrub-connection-count-sample`). Rate-limited
  packets count whether or not they were over the rate, and also when the
  allowlist exempts them from it. Packets from a blocked source may count as
  blocked instead (incident reason `blocked_ip` or `policy_block`) when more
  than 4 rules cover the destination, because the source is then checked first;
  a `pass` rule still wins. Rule drops (and, in
  monitor mode, would-be drops) are also logged as incidents with reason
  `rule_match`, sampled like all incidents. For exact packets and bytes per rule,
  matched and dropped, see [rule counters](operations.md#rule-counters).
- `packetyeeter_scrub_settings_overridden` (gauge): built-in filter settings
  that currently differ from the collector's startup flags (see
  [built-in filter settings](operations.md#built-in-filter-settings)).
- `packetyeeter_scrub_settings_failed` (gauge): settings from the last analyzer
  update that could not be applied. Above 0 means the node runs with something
  else than requested; `yeetctl settings get` shows the reason.
- `packetyeeter_scrub_rules_active{family}` (gauge): rules installed, `ipv4`
  or `ipv6`.
- With `-scrub-hw-predrop`, see
  [drops in the network card](operations.md#drops-in-the-network-card):
  - `packetyeeter_scrub_hw_up` (gauge): 1 while the network card can be used, 0
    while XDP has to drop everything (the log says why). A card that refuses every
    new rule can still be 1, so also watch `reason="refused"` below and
    `packetyeeter_scrub_hw_errors_total{op="install"}`.
  - `packetyeeter_scrub_hw_packets_total{family}` and
    `packetyeeter_scrub_hw_bytes_total{family}` (counters): dropped in the card.
    They are already part of `packetyeeter_scrub_packets_total{verdict="drop"}`,
    `packetyeeter_scrub_bytes_total{verdict="drop"}` and
    `packetyeeter_scrub_rule_matches_total{action="drop"}`, so do not add them up.
  - `packetyeeter_scrub_hw_rules` and `packetyeeter_scrub_hw_filters` (gauges):
    rules in the card and the filters they need.
  - `packetyeeter_scrub_hw_stuck_filters` (gauge): filters that could not be
    removed and still drop. Alert on anything above 0.
  - `packetyeeter_scrub_hw_skipped_rules{reason}` (gauge): rules that stay in XDP although
    they drop at least `-scrub-hw-predrop-min-pps`: `condition` (the card cannot
    match it exactly, or only with more than 64 filters), `overlap` (an earlier
    rule can match the same packets), `local` (covers the node's own, multicast or
    link-local addresses), `capacity` (all 1024 filters are in use), `refused` (the
    card refused or lost it, which also happens when it is full; the log has the
    reason) or `waiting` (its turn has not come yet).
  - The packets and bytes, here and in the drop totals, are always 2.5 seconds old, so
    that rates over a few seconds are right.
  - `packetyeeter_scrub_hw_errors_total{op}` (counter): failed operations on the card
    (`open`, `install`, `remove`, `read`).
- `packetyeeter_scrub_fingerprint_buckets` (gauge): fingerprint buckets read
  in the last `-fingerprint-interval`, before the caps, including those
  [with less detail](operations.md#fingerprints). Those that only hold a total
  are neither sent nor counted as capped.
- `packetyeeter_scrub_fingerprint_overflow_total` (counter): packets not
  fingerprinted because the map was full (a new bucket that did not fit), or,
  rarely, because the insert lost a bucket-lock race or a bucket reached 2^32
  packets on one CPU within an interval. A full map or a
  timed-out bucket lock stops new buckets on that CPU until the next interval;
  existing buckets keep counting. A rising rate is expected under spoofed-source
  floods; the sent top buckets then reflect the earliest traffic of each interval. With
  [`-fingerprint-exact-totals`](operations.md#fingerprints) it stays near zero
  unless a flood is spread over more than about 16,000 destination addresses
  (8,000 if some of the packets to each are dropped). While it rises then, totals
  of any destination can be too low.
- `packetyeeter_scrub_fingerprint_capped_total{kind}` (counter): buckets
  (`kind="bucket"`) and destinations (`kind="destination"`) not sent because of
  `-fingerprint-top` or the 256-destination cap per interval. Buckets of cut
  destinations count as cut buckets too.
- `packetyeeter_scrub_fingerprint_drain_errors_total` (counter): intervals
  in which switching or draining a fingerprint map failed. What was read is
  still sent; the rest of the map is drained before XDP writes to it again
  and reported with the next interval.

The fingerprint metrics are only exported when `-fingerprint-interval` is
non-zero.

With `-scrub-syn-cookies` on or auto (see
[SYN cookies](operations.md#syn-cookies)):

- `packetyeeter_scrub_syncookie_total{family,event}` (counter), `family`
  `ipv4` or `ipv6`. `event`:
  - `challenge`: SYN answered with a cookie SYN-ACK instead of being forwarded.
  - `dry_run`: SYN that would have been challenged (`-dry-run`, or a
    `-policy` monitor source); it was forwarded.
  - `valid`: answer with a valid cookie; its source is now verified.
  - `invalid`: answer candidate (a RST in `oos` style, a bare ACK in `reset`
    style) from an unverified source without a valid cookie; forwarded. Mostly
    ordinary connections that were open before challenges started.
  - `passed`: SYN from a verified source to a challenged destination,
    forwarded.
  - `unsupported`: SYN that cannot be answered (IPv4 options, IPv6 extension
    headers, fragments), dropped.
  - `error`: the kernel could not generate a cookie; the SYN was forwarded.
    Should stay 0.
  - `activated`: auto mode started challenging a destination slot.
  - `activated_all`: auto mode started challenging all destinations of both
    families, because of `-scrub-syn-cookie-total-syn-pps`; counted under the
    family of the SYN that went over it.
  - `suppressed`: SYN from an unverified source over
    `-scrub-syn-cookie-max-pps`; dropped without a challenge (forwarded and
    counted instead of `dry_run` in `-dry-run`).
  Challenged, suppressed and unsupported SYNs and consumed answers also count as
  `packetyeeter_scrub_packets_total{verdict="drop"}`.
- `packetyeeter_scrub_syncookie_verified_sources{family}` (gauge): sources
  verified less than `-scrub-syn-cookie-ttl` ago, counted at scrape time.

With `-scrub-connections` above 0 (see
[connection tracking](operations.md#connection-tracking)):

- `packetyeeter_scrub_connection_packets_total{family,event}` (counter),
  `family` `ipv4` or `ipv6`: TCP packets other than the opening SYN to a
  destination with an `UNESTABLISHED` rule. `event`:
  - `known`: of a remembered connection.
  - `admitted`: the second matching packet of a connection, which is
    remembered from now on.
  - `unestablished`: of no known connection; dropped or only counted, as the
    rule says.
  With `-scrub-connection-count-sample N`, `known` and `unestablished` are
  estimates in steps of N where the rules only count. `admitted` is not scaled
  up.

## Collector policy counters

`packetyeeter_policy_blocked_packets_total{family}` and
`packetyeeter_policy_blocked_bytes_total{family}` count packets matching a
`-policy CIDR=block` rule, in host and scrub mode. `family` is `ipv4` or
`ipv6`. They are per-CPU kernel counters summed at scrape time, so unlike
`packetyeeter_kernel_incidents_total{reason="policy_block"}` they are not
capped by the incident emit budget. In monitor mode (`-dry-run`) they count
matches that were passed instead of dropped. Packets skip the counters, and
the policy check, when they are:

- from an allowlisted source;
- from a source whose most specific `-policy` match is a `monitor` rule;
- not IPv4 or IPv6 (ARP and other non-IP frames), have an Ethernet/VLAN header
  that does not parse, or are stacked deeper than the parsed VLAN tags (host
  mode passes unparseable frames and, outside monitor mode, drops over-stacked
  VLAN frames fail-closed; scrub mode counts both as malformed);
- truncated before the end of the fixed IPv4/IPv6 header (host mode passes
  them), or in scrub mode have a bad IP version or IPv4 IHL (malformed);
- in scrub mode, from an impossible source such as `127.0.0.1` (malformed);
- in scrub mode, addressed to a multicast, broadcast, or IPv6 link-local
  destination, or IPv6 neighbour discovery (ICMPv6 133-137 with hop limit 255)
  to one of the node's own addresses;
- in scrub mode, matched first by a scrub PASS or DROP rule.

Bytes cover the linear part of each frame, so multi-buffer (jumbo) frames are
undercounted. There is no per-source breakdown; use incidents for sampled
source addresses.

## Collector perf-ring health

`packetyeeter_perf_lost_samples_total{reader}` counts records the kernel could
not deliver before the collector drained the perf ring. The bounded `reader`
label is `tcp_metadata` or `incidents`. Any sustained increase means telemetry
is incomplete; inspect collector CPU/load and incident volume before treating
an absence of signals as clean traffic.

`packetyeeter_perf_short_records_total{reader}` counts perf-ring records that
the collector rejects because they are shorter than the kernel struct. It uses
the same `reader` label. Any increase means the collector and the loaded eBPF
object do not agree on the record layout.

## Collector incident log

The collector logs the first kernel incident of each reason in each 10-second
interval as one `Warn` line, `Kernel-space enforcement incident`, with the
fields `ip`, `reason`, and `kernel_timestamp`. If more incidents of that reason
occur in the interval, it logs one `Warn` line at the end of the interval,
`Kernel-space enforcement incident summary`, with the fields `reason`,
`count`, and `interval`. `count` includes the first incident. Use
`packetyeeter_kernel_incidents_total{reason}` for exact counts; it counts every
incident record the collector receives.
