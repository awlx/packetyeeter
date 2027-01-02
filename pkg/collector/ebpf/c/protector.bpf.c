//go:build ignore
// +build ignore

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <linux/pkt_cls.h> 
#include <linux/if_vlan.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// --- Configuration ---
// Increased map sizes for handling large-scale DDoS
#define BLOCK_MAP_SIZE 3000000
#define HANDSHAKES_MAP_SIZE 500000
// Bad-flags scanners tracked for telemetry. LRU so a spoofed-source scan flood
// evicts the oldest entry instead of failing inserts (E2BIG) once full, which
// would otherwise blind the userspace signal pipeline to every new scanner.
#define BADFLAGS_MAP_SIZE 100000
// Clients tracked for egress byte accounting. LRU, so the coldest client is
// evicted under high cardinality instead of insertions failing.
#define EGRESS_MAP_SIZE 200000

// IPv6 extension-header next-header values, and the cap on how many we walk
// before giving up. A packet's real L4 protocol can hide behind these; without
// walking them, dispatching on ip6->nexthdr alone lets one extension header
// bypass every IPv6 L4 check (ICMPv6/UDP/fragment/TCP).
#define IP6_EXT_HOPOPTS   0   // Hop-by-Hop Options
#define IP6_EXT_ROUTING   43  // Routing
#define IP6_EXT_FRAGMENT  44  // Fragment (fixed 8 bytes)
#define IP6_EXT_DSTOPTS   60  // Destination Options
#define MAX_IPV6_EXT_HEADERS 8

#ifndef IP_MF
#define IP_MF 0x2000
#endif
#ifndef IP_OFFSET
#define IP_OFFSET 0x1FFF
#endif

// --- Data Structures ---

struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct tcp_session_key {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
};

struct tcp_session_key_v6 {
    struct in6_addr saddr;
    struct in6_addr daddr;
    __u16 sport;
    __u16 dport;
};

struct handshake_status {
    __u64 begin_time;
    __u64 synack_time;
    __u8 synack_sent;
    __u8 pad[7];
};

struct rate_limit {
    __u64 last_time;
    __u64 count;
    // incident_emitted is set the first time this key exceeds the limit in the
    // current 1s window so incident telemetry is edge-triggered. Without it a
    // single over-limit source emits on every subsequent packet and consumes
    // the whole per-CPU incident budget, drowning other sources.
    __u8  incident_emitted;
    __u8  pad[7];
};

// Bad TCP flag scan classification, stored alongside the last-seen
// timestamp so userspace can emit a structured SIGNAL_BAD_FLAGS signal
// (with a human-readable reason) instead of just knowing "something bad
// happened from this IP at some point".
#define BAD_FLAGS_NONE     0
#define BAD_FLAGS_SYN_FIN  1
#define BAD_FLAGS_XMAS     2
#define BAD_FLAGS_NULL     3

#define BAD_FLAGS_REFRESH_NS 500000000ULL

struct bad_flags_info {
    __u64 last_seen;
    __u32 scan_type;  // one of BAD_FLAGS_*
    __u32 flags_raw;  // raw TCP flag bits (fin,syn,rst,psh,ack,urg,ece,cwr from bit 0)
};

// Structured incident logging: every XDP_DROP decision made by the
// collector's own kernel-space enforcement (as opposed to blocks
// commanded by the analyzer) emits one of these onto the `incidents`
// perf event array, so operators get a per-packet audit trail (source,
// reason, timestamp) instead of only aggregate counters.
#define INCIDENT_BLOCKED_IP   1 // Matched blocked_ips/blocked_ips_v6 (analyzer-issued block)
#define INCIDENT_POLICY_BLOCK 2 // Matched an operator -policy CIDR with action=block
#define INCIDENT_ICMP_RATE    3 // ICMP/ICMPv6 rate limit exceeded
#define INCIDENT_UDP_RATE     4 // UDP rate limit exceeded
#define INCIDENT_UDP_FRAG     5 // Fragmented UDP/IPv6 fragment extension header
#define INCIDENT_BAD_FLAGS    6 // SYN+FIN / Xmas / NULL scan TCP flags
#define INCIDENT_MALFORMED    7 // Unparseable/over-limit headers, TCP header split by fragmentation, impossible source (fail-closed drop)
#define INCIDENT_RULE_MATCH   8 // Scrub-mode runtime rule (DROP, or RATE_LIMIT over its rate)

struct incident_event {
    __u64 timestamp;
    __u32 saddr_v4;
    __u8  saddr_v6[16];
    __u8  is_v6;
    __u8  reason;
    __u8  pad[2]; // Explicit padding: keeps sizeof() at 32 bytes with no
                  // compiler-inserted gaps, so the Go-side mirror struct
                  // can be decoded with a plain sequential binary.Read.
};

// Per-CIDR policy engine: lets an operator force a BLOCK or MONITOR
// decision for a whole network range, independent of (and checked before)
// the rest of the detection pipeline. MONITOR forces monitor-mode
// (log-only, never drop) for matching sources even when the collector is
// otherwise enforcing; BLOCK always drops matching sources outright
// (subject to the same global dry-run/monitor override as everything
// else, so operators can dry-run a new policy before it takes effect).
#define POLICY_NONE    0
#define POLICY_BLOCK   1
#define POLICY_MONITOR 2

struct policy_entry {
    __u32 action; // one of POLICY_*
};

struct lpm_key_v4 {
    __u32 prefixlen;
    __u32 data;
};

struct lpm_key_v6 {
    __u32 prefixlen;
    __u8 data[16];
};

// --- Maps (Libbpf style) ---

// Use LRU_HASH to automatically evict old entries if the map fills up during extreme attacks.
// This ensures we never stop blocking NEW attackers just because the map is full.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, BLOCK_MAP_SIZE);
    __type(key, __u32);
    __type(value, __u64);
} blocked_ips SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, BLOCK_MAP_SIZE);
    __type(key, struct in6_addr);
    __type(value, __u64);
} blocked_ips_v6 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, HANDSHAKES_MAP_SIZE);
    __type(key, struct tcp_session_key);
    __type(value, struct handshake_status);
} pending_handshakes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, HANDSHAKES_MAP_SIZE);
    __type(key, struct tcp_session_key_v6);
    __type(value, struct handshake_status);
} pending_handshakes_v6 SEC(".maps");

// Scrub-mode twins of pending_handshakes(_v6): a SYN flood from random sources
// inserts (and, once full, evicts) on every packet, and the common LRU list
// lock serialised that across CPUs. Per-CPU LRU lists keep the shared hash
// table, so an ACK on another CPU still finds the SYN's entry.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __uint(max_entries, HANDSHAKES_MAP_SIZE);
    __type(key, struct tcp_session_key);
    __type(value, struct handshake_status);
} scrub_handshakes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __uint(max_entries, HANDSHAKES_MAP_SIZE);
    __type(key, struct tcp_session_key_v6);
    __type(value, struct handshake_status);
} scrub_handshakes_v6 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, BLOCK_MAP_SIZE);
    __type(key, __u32);
    __type(value, struct rate_limit);
} icmp_rates SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, BLOCK_MAP_SIZE);
    __type(key, struct in6_addr);
    __type(value, struct rate_limit);
} icmp_rates_v6 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, BLOCK_MAP_SIZE);
    __type(key, __u32);
    __type(value, struct rate_limit);
} udp_rates SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, BLOCK_MAP_SIZE);
    __type(key, struct in6_addr);
    __type(value, struct rate_limit);
} udp_rates_v6 SEC(".maps");

// AllowList Maps (LPM Trie)
// Used to prevent blocking of trusted IPs/Subnets
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v4);
    __type(value, __u64); // Value doesn't matter, existence check
} allowlist_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v6);
    __type(value, __u64);
} allowlist_v6 SEC(".maps");

// Per-CIDR policy engine maps (see struct policy_entry above).
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v4);
    __type(value, struct policy_entry);
} policy_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v6);
    __type(value, struct policy_entry);
} policy_v6 SEC(".maps");

// POLICY_BLOCK matches by family (POLICY_STATS_*). Per-CPU totals rather than
// a per-source map: a spoofed flood from a blocked prefix would otherwise
// churn a shared LRU on every packet.
#define POLICY_STATS_V4   0
#define POLICY_STATS_V6   1
#define POLICY_STATS_SIZE 2

struct policy_counter {
    __u64 packets;
    __u64 bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, POLICY_STATS_SIZE);
    __type(key, __u32);
    __type(value, struct policy_counter);
} policy_block_stats SEC(".maps");

// Bad Flags (TCP) - separate because handled by existing logic, but could unify?
// Keeping existing logical to minimize drift for now.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, BADFLAGS_MAP_SIZE);
    __type(key, __u32);
    __type(value, struct bad_flags_info);
} bad_flags SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, BADFLAGS_MAP_SIZE);
    __type(key, struct in6_addr);
    __type(value, struct bad_flags_info);
} bad_flags_v6 SEC(".maps");

// Cumulative egress (server -> client) byte counters, keyed by the client
// address. This is what makes sustained-download/enumeration detection
// possible without HAProxy stick tables: HAProxy cannot report transferred
// bytes over SPOE at all, because `bytes_out` is stream-scoped, is zeroed for
// every new stream, and the on-http-response event fires before the response
// body is transferred. Counting on the TC egress path instead measures real
// wire bytes, so chunked and streamed responses are accounted correctly.
//
// Values are monotonic and never reset in kernel space; userspace diffs them
// per poll. LRU so a high-cardinality client population evicts the coldest
// entry rather than failing inserts once full - an evicted-then-reinserted
// entry looks like a counter reset to userspace, which is handled there.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, EGRESS_MAP_SIZE);
    __type(key, __u32);
    __type(value, __u64);
} egress_bytes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, EGRESS_MAP_SIZE);
    __type(key, struct in6_addr);
    __type(value, __u64);
} egress_bytes_v6 SEC(".maps");

// config_map indices (userspace must stay in sync with pkg/collector/ebpf/config.go):
//   0 = ICMP rate limit (pps)
//   1 = monitor/dry-run mode (nonzero = never XDP_DROP)
//   2 = UDP rate limit (pps)
//   3 = egress accounting enable
//   4 = UDP/IPv6 fragment mode (see CONFIG_KEY_UDP_FRAG_MODE)
//   5 = scrub mode: per-CPU slow-path packets per second (0 = unlimited)
//   6 = scrub mode: fingerprint generation (0 = off; parity selects the map)
//   7-11, 15 = scrub mode: SYN cookies (see CONFIG_KEY_SC_*)
//   12 = do not check TCP flags (nonzero = off)
//   13 = scrub mode: tables known to be empty (see SCRUB_EMPTY_*)
//   14 = scrub mode: rules (see CONFIG_KEY_SCRUB_RULES)
//   16 = ICMPv6 error rate limit (pps; see CONFIG_KEY_ICMP6_ERR_LIMIT)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 32);
    __type(key, __u32);
    __type(value, __u32);
} config_map SEC(".maps");

// Per-CPU scratch for parse_tcp_timestamp. Replaces the previous 40-byte stack
// buffer: kernels 5.15/6.8 reject the option walk's variable-offset reads of a
// stack buffer ("invalid variable-offset read from stack R1"), which broke
// tc_ingress_syn_monitor on those kernels. The walk offsets are masked below
// 64 in asm, so every read stays statically inside this 128-byte per-CPU
// value; per-CPU also keeps concurrent TC invocations from clobbering each
// other. Bytes past the copied options region keep the previous call's data,
// but the gates below only read bytes inside the copied region (see the
// per-read bounds comments), so stale bytes can never yield a timestamp.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8[128]);
} ts_scratch_map SEC(".maps");

// Perf Event Array for Fingerprinting
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} events SEC(".maps");

// Perf Event Array for structured incident logging (see struct
// incident_event above). Kept separate from `events` so userspace can
// decode a single fixed struct layout per ring instead of a discriminated
// union.
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} incidents SEC(".maps");

// Metadata struct
struct event_metadata {
    __u8  saddr_v6[16];
    __u32 saddr_v4;
    __u32 rtt_us;
    __u32 seq;         // TCP sequence number for pattern analysis
    __u32 ts_val;      // TCP timestamp value (TSval)
    __u32 ts_ecr;      // TCP timestamp echo reply (TSecr)
    __u16 sport;
    __u16 dport;
    __u16 window;
    __u16 len;
    __u16 mss;         // Maximum segment size (from TCP options)
    __u8  protocol;
    __u8  type;        // 1 = JA4T (SYN), 2 = RTT (ACK), 3 = Connection Pattern
    __u8  is_v6;
    __u8  ttl;
    __u8  tcp_flags;   // Raw TCP flags byte for analysis
    __u8  ipv6_ext_headers; // Count of IPv6 extension headers
    __u8  has_timestamp;    // 1 if TCP timestamp option present
    __u8  entropy_score;    // Payload entropy estimate (0-100)
};

// --- Helpers ---

// Hash for picking slots and samples. The sum over all words i of
// scrub_hash_keys[i] * word[i] (mod 2^64) plus a key, of which the top 32 bits
// are used, is strongly universal: without the keys, any two different inputs
// collide only by chance, however they were chosen. That needs a key of its own
// for every word, so callers number the words, from 1. The loader sets random
// keys on each load.
#define HASH_KEYS 10
volatile const __u64 scrub_hash_keys[HASH_KEYS] = {};

static __always_inline __u64 hash_mix(__u64 h, const int i, __u32 w) {
    return h + scrub_hash_keys[i] * w;
}

static __always_inline __u64 hash_v6(__u64 h, const int i, struct in6_addr *a) {
    h = hash_mix(h, i, a->in6_u.u6_addr32[0]);
    h = hash_mix(h, i + 1, a->in6_u.u6_addr32[1]);
    h = hash_mix(h, i + 2, a->in6_u.u6_addr32[2]);
    return hash_mix(h, i + 3, a->in6_u.u6_addr32[3]);
}

// Scrub mode only: admission to the per-source rate maps. A flood from random
// sources would insert into (and, once full, evict from) an LRU on every
// packet, for sources that each send a packet or two. Sources therefore count
// in a fixed array of hashed slots first and enter the LRU only once their
// slot passes a small share of the limit. Sources sharing a slot are admitted
// early; that only costs an insert, since the limit is always enforced on the
// source's own LRU count. The slots are shared by all CPUs, so spreading one
// source over RX queues does not keep it out.
//
// A slot also remembers when one of its sources was last counted in the LRU.
// If that was not in this window or the one before, no source of the slot has
// a live count there, and the LRU lookup, a likely cache miss, is skipped.
#define RATE_GATE_BITS  20
#define RATE_GATE_SLOTS (1 << RATE_GATE_BITS)
// Upper bound on the packets per window a source may send untracked. Userspace
// does not see them either and reports a flood from 1000 pps (rateMinFloodPPS),
// so this is how far over that a new source's first second can go unreported.
// Floods from random sources pass the gate from RATE_GATE_SLOTS * 64 = 67M pps.
#define RATE_GATE_MAX   64

struct rate_gate_slot {
    __u32 window;
    __u32 state;    // low half: packets this window; high half: rate_gate_mark
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, RATE_GATE_SLOTS);
    __type(key, __u32);
    __type(value, struct rate_gate_slot);
} rate_gate SEC(".maps");

// About one second, and longer than a rate_limit window: a count last touched
// two windows ago has expired.
static __always_inline __u32 rate_gate_window(__u64 now) {
    return now >> 30;
}

// Returns the source's slot, moved on to the current window. CPUs racing over
// a new window lose a few counts or a mark, which at worst lets a source send
// its untracked share once more.
static __always_inline struct rate_gate_slot *rate_gate_slot(__u32 hash, __u64 now) {
    __u32 idx = hash >> (32 - RATE_GATE_BITS);
    struct rate_gate_slot *slot = bpf_map_lookup_elem(&rate_gate, &idx);
    if (slot && slot->window != rate_gate_window(now)) {
        slot->window = rate_gate_window(now);
        slot->state &= 0xFFFF0000;
    }
    return slot;
}

// 15 bits of the window number. The top bit tells a mark from an unused slot.
static __always_inline __u32 rate_gate_mark(__u64 now) {
    return (rate_gate_window(now) & 0x7FFF) | 0x8000;
}

static __always_inline void rate_gate_set_tracked(struct rate_gate_slot *slot, __u64 now) {
    __u32 mark = rate_gate_mark(now);
    if (slot->state >> 16 != mark)
        slot->state = mark << 16 | (slot->state & 0xFFFF);
}

static __always_inline int rate_gate_tracked(struct rate_gate_slot *slot, __u64 now) {
    __u32 mark = slot->state >> 16;
    return mark && ((rate_gate_mark(now) - mark) & 0x7FFF) <= 1;
}

// Counts the packet and returns 0 until quiet packets were counted in this
// window. The count stops there, so it never runs into the mark.
static __always_inline int rate_gate_over(struct rate_gate_slot *slot, __u32 quiet) {
    if ((slot->state & 0xFFFF) >= quiet)
        return 1;
    __sync_fetch_and_add(&slot->state, 1);
    return 0;
}

static __always_inline int rate_gate_admits(struct rate_gate_slot *slot, __u32 limit) {
    __u32 quiet = limit >> 3;
    if (quiet > RATE_GATE_MAX)
        quiet = RATE_GATE_MAX;
    return rate_gate_over(slot, quiet);
}

// Check rate limit. Returns 1 if limit exceeded (block), 0 if OK.
// gated: a source not in the map yet must first pass rate_gate_admits, so a
// new source may send up to limit/8 packets more in its first window.
// When first_trip is non-NULL it is set to 1 only on the first packet in the
// current 1s window that crossed the limit (edge-triggered incident signal).
static __always_inline int check_rate_limit(void *map, void *key, __u32 limit, __u64 now, __u8 *first_trip,
                                            const int gated, __u32 hash) {
    if (first_trip)
        *first_trip = 0;
    struct rate_gate_slot *slot = gated ? rate_gate_slot(hash, now) : NULL;
    int tracked = !slot || rate_gate_tracked(slot, now);
    if (!tracked && !rate_gate_admits(slot, limit))
        return 0;
    struct rate_limit *rate = bpf_map_lookup_elem(map, key);
    if (rate) {
        if (slot)
            rate_gate_set_tracked(slot, now);
        if (now - rate->last_time > 1000000000) {
            // New 1s window. A benign race here (two CPUs both resetting, or a
            // reset racing an increment) only mis-counts by ~1 packet at the
            // window boundary, so the reset is left as a plain store.
            rate->last_time = now;
            rate->count = 1;
            rate->incident_emitted = 0;
            return 0;
        } else {
            // The value is shared across CPUs for a given source; a plain
            // read-modify-write loses increments under a same-source flood
            // spread over RX queues, which lets the flood stay under `limit`.
            // Increment atomically, then re-read the counter to test it.
            //
            // We deliberately do NOT use the value returned by
            // __sync_fetch_and_add here: a fetching atomic add compiles to the
            // BPF_ATOMIC | BPF_FETCH instruction, which requires BPF ISA v3 and
            // Linux 5.12+. This project supports Linux 5.4+, where only the
            // non-fetching atomic add (BPF_XADD) is available. Discarding the
            // return value keeps clang emitting BPF_XADD. Re-reading the shared
            // counter afterwards can observe a slightly higher value if other
            // CPUs incremented concurrently, which only makes the limit trip
            // marginally earlier under a flood - a safe direction.
            __sync_fetch_and_add(&rate->count, 1);
            __u64 count = rate->count;
            if (count > limit) {
                if (rate->incident_emitted == 0) {
                    rate->incident_emitted = 1;
                    if (first_trip)
                        *first_trip = 1;
                }
                return 1;
            }
            return 0;
        }
    } else {
        // Another source of the slot is tracked, this one is not.
        if (slot && tracked && !rate_gate_admits(slot, limit))
            return 0;
        if (slot)
            rate_gate_set_tracked(slot, now);
        struct rate_limit new_rate = { .last_time = now, .count = 1, .incident_emitted = 0 };
        bpf_map_update_elem(map, key, &new_rate, BPF_ANY);
        return 0;
    }
}

static __always_inline int check_tcp_flags(struct tcphdr *tcp) {
    if (tcp->syn && tcp->fin) return BAD_FLAGS_SYN_FIN;
    if (tcp->fin && tcp->urg && tcp->psh) return BAD_FLAGS_XMAS;
    // NULL scan check: all 0.
    // Note: res1, doff, res2 are not flags. We just check the flag bits.
    // Standard flags: fin,syn,rst,psh,ack,urg,ece,cwr
    if (!tcp->syn && !tcp->ack && !tcp->rst && !tcp->fin && !tcp->urg && !tcp->psh) return BAD_FLAGS_NULL;
    return BAD_FLAGS_NONE;
}

static __always_inline __u32 tcp_flags_raw(struct tcphdr *tcp) {
    return (__u32)tcp->fin
        | ((__u32)tcp->syn << 1)
        | ((__u32)tcp->rst << 2)
        | ((__u32)tcp->psh << 3)
        | ((__u32)tcp->ack << 4)
        | ((__u32)tcp->urg << 5)
        | ((__u32)tcp->ece << 6)
        | ((__u32)tcp->cwr << 7);
}

// ipv4_tcp_header returns a bounds-checked pointer to the TCP header, honoring
// the IHL field so IP options are skipped. IHL is attacker-controlled, so it is
// validated (5..15 32-bit words) and the computed offset is bounds-checked
// before use. Returns NULL if the header cannot be located. Locating TCP at a
// fixed 20-byte offset (ignoring IHL) reads IP option bytes as TCP flags, which
// lets a SYN+FIN/Xmas/NULL scan carrying a single IP option evade
// check_tcp_flags (and corrupts JA4T/timestamp parsing in the TC path).
static __always_inline struct tcphdr *ipv4_tcp_header(struct iphdr *ip, void *data_end) {
    __u32 ihl = ip->ihl;
    if (ihl < 5 || ihl > 15)
        return 0;
    struct tcphdr *tcp = (void *)ip + ihl * 4;
    if ((void *)(tcp + 1) > data_end)
        return 0;
    return tcp;
}

// ipv4_tiny_tcp_frag reports a TCP fragment that splits the 20-byte TCP header:
// a first fragment that ends inside it, or a later one that starts inside it
// (RFC 1858, RFC 3128). Real senders do not produce these: it would take a
// link with an MTU below 100 bytes. But the receiver reassembles them into a segment whose ports
// and flags no check has seen. The declared length decides, not the frame's:
// bytes behind the IP packet (Ethernet padding) are the sender's to choose and
// must not pass for the rest of the header.
static __always_inline int ipv4_tiny_tcp_frag(struct iphdr *ip) {
    __u16 frag = bpf_ntohs(ip->frag_off);
    if (ip->protocol != IPPROTO_TCP || !(frag & (IP_MF | IP_OFFSET)))
        return 0;
    if (frag & IP_OFFSET)
        return (frag & IP_OFFSET) * 8 < sizeof(struct tcphdr);
    return bpf_ntohs(ip->tot_len) < ip->ihl * 4 + sizeof(struct tcphdr);
}

// Per-CPU emission budgets. Under a multi-Mpps flood the program would
// otherwise call bpf_perf_event_output once per dropped packet (incidents) and
// once per SYN (events), saturating the perf ring - which drops events for
// everyone and burns CPU on the per-event copy and wakeup - exactly when the
// host is most loaded. These cap telemetry emits per CPU per 1s window;
// enforcement (the XDP_DROP itself, and the handshake tracking) is unaffected,
// only the audit/telemetry stream is sampled. Per-CPU so there is no
// cross-core contention on the counter.
#define MAX_EMITS_PER_SEC_PER_CPU 1000

struct emit_budget {
    __u64 window_start;
    __u64 count;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct emit_budget);
} incident_budget SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct emit_budget);
} event_budget SEC(".maps");

// emit_allowed returns whether a telemetry emit is within this CPU's per-second
// budget, advancing the window and count. Fails open (emits) if the budget map
// is unexpectedly missing.
static __always_inline int emit_allowed(void *budget_map, __u64 now) {
    __u32 k = 0;
    struct emit_budget *b = bpf_map_lookup_elem(budget_map, &k);
    if (!b)
        return 1;
    if (now - b->window_start > 1000000000ULL) {
        b->window_start = now;
        b->count = 1;
        return 1;
    }
    if (b->count >= MAX_EMITS_PER_SEC_PER_CPU)
        return 0;
    b->count++;
    return 1;
}

// CONFIG_KEY_EGRESS_ACCOUNTING is the config_map index userspace sets to enable
// egress byte accounting. It defaults to 0 (disabled) so the accounting costs
// nothing but a single array lookup per egress packet until an operator turns
// it on. Indices 0, 1 and 2 are the ICMP limit, monitor mode and UDP limit.
#define CONFIG_KEY_EGRESS_ACCOUNTING 3

// CONFIG_KEY_UDP_FRAG_MODE controls fragmented UDP / IPv6 fragment handling.
//   0 = rate (default): do not hard-drop solely for fragmentation; subject
//       identifiable UDP fragments to the normal UDP rate limit. Needed on
//       low-MTU / VPN paths where fragmentation is routine legitimate traffic.
//   1 = drop: legacy unconditional drop of fragmented UDP (v4) and any IPv6
//       Fragment extension header.
#define CONFIG_KEY_UDP_FRAG_MODE 4
#define UDP_FRAG_MODE_RATE 0
#define UDP_FRAG_MODE_DROP 1

static __always_inline int egress_accounting_enabled(void) {
    __u32 key = CONFIG_KEY_EGRESS_ACCOUNTING;
    __u32 *enabled = bpf_map_lookup_elem(&config_map, &key);
    return enabled && *enabled;
}

static __always_inline __u32 udp_frag_mode(void) {
    __u32 key = CONFIG_KEY_UDP_FRAG_MODE;
    __u32 *mode = bpf_map_lookup_elem(&config_map, &key);
    if (mode && *mode == UDP_FRAG_MODE_DROP)
        return UDP_FRAG_MODE_DROP;
    return UDP_FRAG_MODE_RATE;
}

// IPv6 Fragment header (fixed 8 bytes).
struct ip6_frag_hdr {
    __u8 nexthdr;
    __u8 reserved;
    __be16 frag_off;
    __be32 identification;
};

#define IP6_FRAG_OFFSET 0xFFF8 // in bytes, after bpf_ntohs

// account_egress_v4/v6 add this packet's length to the client's cumulative
// counter. The add is atomic because the same client can be transmitted to from
// several CPUs concurrently, and a lost update here would silently understate a
// download. On the first packet the entry does not exist yet, so it is created
// with this packet's length; a racing creation is resolved by BPF_ANY
// overwriting with an equal value, which loses at most one packet's bytes.
static __always_inline void account_egress_v4(__u32 client, __u64 len) {
    __u64 *total = bpf_map_lookup_elem(&egress_bytes, &client);
    if (total) {
        __sync_fetch_and_add(total, len);
        return;
    }
    bpf_map_update_elem(&egress_bytes, &client, &len, BPF_ANY);
}

static __always_inline void account_egress_v6(struct in6_addr *client, __u64 len) {
    __u64 *total = bpf_map_lookup_elem(&egress_bytes_v6, client);
    if (total) {
        __sync_fetch_and_add(total, len);
        return;
    }
    bpf_map_update_elem(&egress_bytes_v6, client, &len, BPF_ANY);
}

// emit_incident_v4/v6 record a structured incident (source, reason,
// timestamp) onto the `incidents` perf event array for XDP_DROP decisions made
// by the collector's own kernel-space enforcement, sampled to the per-CPU
// budget so a flood cannot saturate the ring.
static __always_inline void emit_incident_v4(struct xdp_md *ctx, __u32 saddr, __u8 reason, __u64 now) {
    if (!emit_allowed(&incident_budget, now))
        return;
    struct incident_event inc = {};
    inc.timestamp = now;
    inc.saddr_v4 = saddr;
    inc.is_v6 = 0;
    inc.reason = reason;
    bpf_perf_event_output(ctx, &incidents, BPF_F_CURRENT_CPU, &inc, sizeof(inc));
}

static __always_inline void emit_incident_v6(struct xdp_md *ctx, struct in6_addr *saddr, __u8 reason, __u64 now) {
    if (!emit_allowed(&incident_budget, now))
        return;
    struct incident_event inc = {};
    inc.timestamp = now;
    __builtin_memcpy(inc.saddr_v6, saddr, 16);
    inc.is_v6 = 1;
    inc.reason = reason;
    bpf_perf_event_output(ctx, &incidents, BPF_F_CURRENT_CPU, &inc, sizeof(inc));
}

// Parse TCP timestamp option
// Returns 1 if timestamp found, 0 otherwise
//
// The option walk is bounded to a small, fixed number of iterations. It is
// inlined into the TC ingress SYN paths for both IPv4 and IPv6, and PR #63
// changed the IPv4 caller to locate the TCP header via the variable IHL offset
// (ipv4_tcp_header) rather than a fixed 20-byte offset - correct, but it feeds a
// variable-offset base into this loop. The per-iteration branch states of a
// variable-length option walk grow steeply with the iteration count, and at 10
// iterations (inlined twice) the TC ingress program tipped over the verifier's
// 1M-processed-instruction limit ("BPF program is too large"). Real TCP SYNs put
// the timestamp option within the first few options (Linux/Windows/macOS all
// place it at or before position ~6), so scanning the first
// TCP_TS_MAX_OPTIONS options finds it in practice while keeping the program
// comfortably within the verifier budget. Kept inlined (not a BPF-to-BPF
// subprogram): passing PTR_TO_PACKET to a subprogram is only reliably
// verifiable on Linux 5.10+, and this project targets Linux 5.4+.
//
// The option bytes are first copied into a per-CPU map scratch buffer with
// per-byte bounds checks, and the walk runs over that buffer instead of over
// packet pointers or a stack buffer. On the TC ingress path the TCP base
// offset is no longer a single fixed value (up to three VLAN tags ahead of the
// IPv4 header), and an unrolled variable-length option walk over a
// variable-offset packet pointer made the verifier's pointer-id state explode
// ("BPF program is too large"). Parsing map scalars keeps every iteration
// bounded, no matter where the TCP header sits in the frame. A stack buffer
// was tried first, but kernels 5.15/6.8 reject its variable-offset reads
// ("invalid variable-offset read from stack"); map values are read at any
// variable offset within their static size, so the walk masks its offset
// below 64 (see the loop) and reads stay inside the 128-byte value.
#define TCP_TS_MAX_OPTIONS 8
static __always_inline int parse_tcp_timestamp(struct tcphdr *tcp, void *data_end, __u32 *ts_val, __u32 *ts_ecr) {
    // Initialize outputs
    *ts_val = 0;
    *ts_ecr = 0;

    // Critical: Verify TCP header is within packet bounds before ANY field access
    // The verifier loses context when tcp pointer is passed to this function
    if ((void *)tcp + sizeof(struct tcphdr) > data_end) {
        return 0;
    }

    // TCP header length in bytes
    __u32 tcp_hdr_len = tcp->doff * 4;

    // Sanity check: minimum TCP header is 20 bytes, max is 60
    if (tcp_hdr_len < 20 || tcp_hdr_len > 60) {
        return 0;
    }

    // The declared header must fit in the packet. Accepting a truncated
    // declared header would parse zero-filled stack bytes as options.
    if ((void *)tcp + tcp_hdr_len > data_end) {
        return 0;
    }

    // Copy the options region only. options_len = tcp_hdr_len - 20 bounds the
    // region to the real TCP header: reading a fixed 40 bytes past tcp+20
    // would let a doff==5 SYN treat its first payload bytes as options, so an
    // attacker could forge 08 0A ... payload into a fake timestamp. Per-byte
    // bounds checks prune each read; the walk below then sees only map-value
    // scalars and converges.
    __u32 options_len = tcp_hdr_len - 20;
    __u32 scratch_key = 0;
    __u8 *opt = bpf_map_lookup_elem(&ts_scratch_map, &scratch_key);
    if (!opt) {
        return 0;
    }
    __u8 *src = (__u8 *)(tcp + 1);
    // Loop-form copy: per-iteration packet bounds checks against a
    // variable-offset TCP base multiply the verifier's pkt-range states when
    // unrolled into straight-line code (the 1M-instruction budget blowup in
    // tc_ingress_syn_monitor), so this loop must stay a loop; the verifier
    // keeps one evolving pkt state across its iterations instead.
    #pragma unroll
    for (int i = 0; i < 40; i++) {
        if (i >= (__s32)options_len) {
            break;
        }
        if ((void *)(src + i + 1) > data_end) {
            break;
        }
        opt[i] = src[i];
    }

    // Parse options with a bounded LOOP over the map scratch buffer. The
    // loop form is deliberate: an unrolled walk branches on unknown option
    // bytes at every iteration, and on verifiers with weaker state pruning
    // (e.g. 7.0.0-aws runners) those per-iteration branch states multiply
    // past the 1M-instruction budget ("BPF program is too large"), while a
    // loop keeps one evolving scalar state that pruning merges across
    // iterations. Bounds stay the constant buffer size: bounding by the
    // runtime options_len instead compares two unknown scalars per
    // iteration and also explodes the state space. Bytes past the copied
    // options region are stale, not zero: a malformed option crossing the
    // declared header end can therefore only fail to advance or fall
    // through - the kind and length gates below can never reach the
    // timestamp branch with a stale byte, because the timestamp gate
    // requires the whole 10-byte option to sit inside the copied region.
    int found = 0;
    int off = 0;

    for (int i = 0; i < TCP_TS_MAX_OPTIONS; i++) {
        // Mask keeps every read statically inside the 128-byte map value
        // (off <= 63, widest read off+9).
        asm volatile("%0 &= 0x3f" : "+r"(off));

        if (found || off >= 40 || off + 1 > 40) {
            break;
        }

        __u8 kind = opt[off];

        // End of options list
        if (kind == 0) {
            break;
        }

        // NOP (1-byte option)
        if (kind == 1) {
            off++;
            continue;
        }

        // All other options have length field
        if (off + 2 > 40) {
            break;
        }

        __u8 len = opt[off + 1];

        // Validate length
        if (len < 2) {
            break;
        }

        // TCP Timestamp option (kind=8, len=10). The whole option must fit
        // in the DECLARED options region: off + 10 <= options_len (was
        // <= 40, which accepted a truncated timestamp and reported
        // zero-filled bytes as its TSecr). options_len <= 40 statically,
        // so the widest read stays off+9 <= 39 inside the map value.
        if (kind == 8 && len == 10 && off + 10 <= (__s32)options_len) {
            // Read TSval (bytes 2-5)
            *ts_val = bpf_ntohl(*(__u32 *)&opt[off + 2]);

            // Read TSecr (bytes 6-9)
            *ts_ecr = bpf_ntohl(*(__u32 *)&opt[off + 6]);

            found = 1;
        }

        // Advance to next option (with bounds check)
        if (len <= 40 && off + len <= 40) {
            off += len;
        } else {
            break;
        }
    }

    return found;
}

// Simplified payload entropy estimation
// Returns entropy score 0-100 (0=very low, 100=high/uniform)
// This is NOT true Shannon entropy (too complex for eBPF), but a heuristic:
// - Count unique bytes in first N bytes of payload
// - Detect repeated patterns
// - Return approximation suitable for bot detection
static __always_inline __u8 estimate_payload_entropy(void *payload_start, void *data_end, __u16 max_bytes) {
    if (max_bytes > 64) max_bytes = 64; // Limit for eBPF complexity
    
    __u8 *payload = (__u8 *)payload_start;
    __u8 byte_seen[256] = {0}; // Track which byte values appear
    __u16 unique_count = 0;
    __u16 total_count = 0;
    __u8 prev_byte = 0;
    __u16 repeat_count = 0;
    
    // Sample up to max_bytes
    #pragma unroll
    for (int i = 0; i < 64; i++) {
        if (i >= max_bytes) break;
        if (payload + i >= (__u8 *)data_end) break;
        
        __u8 byte = payload[i];
        total_count++;
        
        // Track unique bytes
        if (byte_seen[byte] == 0) {
            byte_seen[byte] = 1;
            unique_count++;
        }
        
        // Detect repeating bytes (low entropy indicator)
        if (i > 0 && byte == prev_byte) {
            repeat_count++;
        }
        prev_byte = byte;
    }
    
    if (total_count == 0) return 50; // No data, neutral score
    
    // Calculate score based on unique byte ratio and repetition
    // High unique ratio = high entropy
    // Low repetition = higher entropy
    __u32 unique_ratio = (unique_count * 100) / total_count;
    __u32 repeat_ratio = (repeat_count * 100) / total_count;
    
    // Score: unique ratio minus penalty for repetition
    __u32 score = unique_ratio;
    if (repeat_ratio > 50) {
        score = score / 2; // Heavy penalty for >50% repetition
    } else {
        score = score - (repeat_ratio / 2);
    }
    
    if (score > 100) score = 100;
    return (__u8)score;
}

// Count IPv6 extension headers
// Generic IPv6 extension header: next-header byte + length in 8-octet units
// (excluding the first 8 octets), matching Hop-by-Hop/Routing/Destination
// Options. The Fragment header is a fixed 8 bytes; its second byte is
// reserved, not a length.
struct ipv6_ext_hdr {
    __u8 next_hdr;
    __u8 hdr_ext_len;
};

// ipv6_l4_walk walks the IPv6 extension-header chain at l3_off to find the true
// upper-layer protocol and the offset of its header. Dispatching on
// ip6->nexthdr directly lets a single extension header hide the L4 protocol and
// bypass every IPv6 check, so every L4 decision must run off this result.
//
// Returns the L4 offset from the IPv6 header, with the protocol and
// IPV6_L4_FRAG packed above it (see parse_ipv6_l4). Success includes the case
// of exactly MAX_IPV6_EXT_HEADERS extension headers followed by a valid
// upper-layer protocol: the L4 discovered at the supported limit is still
// dispatched.
//
// A Fragment header sets IPV6_L4_FRAG. At offset 0 (a first fragment, or an
// atomic one that is the whole packet) the walk continues behind it, as the
// receiver does. A later fragment has no headers to walk: the protocol is then
// IP6_EXT_FRAGMENT and the offset that of the Fragment header.
//
// Returns -1 only when the chain cannot be inspected: it is truncated (a header
// runs past data_end), it still carries an extension header after
// MAX_IPV6_EXT_HEADERS have been walked (over-limit), it has a second Fragment
// header, or a first fragment ends before its TCP or UDP header does. RFC 7112
// requires the whole chain in the first fragment. The caller treats -1 as
// "cannot inspect" and fails closed in enforcement mode while honoring
// monitor/dry-run mode.
//
// Global, returning a plain number, so the verifier checks the walk once and
// the code behind it once instead of once per possible chain length.
// Layout: bits 0..14 the L4 offset (16 KiB covers 8 maximal option headers),
// bits 16..23 the L4 protocol, bit 24 IPV6_L4_FRAG, bits 25..31 the number of
// extension headers walked (at most MAX_IPV6_EXT_HEADERS + 1).
#define IPV6_L4_OFF_MASK    0x7FFF
#define IPV6_L4_PROTO_SHIFT 16
#define IPV6_L4_FRAG        (1 << 24)
#define IPV6_L4_COUNT_SHIFT 25

// The walk takes a packet context rather than data/data_end pointers: the
// verifier does not accept packet pointers as arguments of global functions.
// One body, instantiated per context type, so XDP and TC share the walk.
#define DEFINE_IPV6_L4_WALK(name, ctx_type)                                          \
__attribute__((noinline)) int name(ctx_type *ctx, __u32 l3_off) {                    \
    if (!ctx)                                                                        \
        return -1;                                                                   \
    void *data = (void *)(long)ctx->data;                                            \
    void *data_end = (void *)(long)ctx->data_end;                                    \
    /* In asm for the reason given in scrub_ipv6_entry. Callers pass the offset */  \
    /* parse_eth_vlan produced, at most eth + 3 parsed VLAN tags = 26 bytes. */      \
    __u64 off = l3_off;                                                              \
    asm volatile("%0 &= 0x3f" : "+r"(off));                                          \
    struct ipv6hdr *ip6 = data + off;                                                \
    if ((void *)(ip6 + 1) > data_end)                                                \
        return -1;                                                                   \
                                                                                     \
    __u8 next = ip6->nexthdr;                                                        \
    void *cur = (void *)(ip6 + 1);                                                   \
    __u32 l4_off = sizeof(*ip6);                                                     \
    __u32 n_ext = 0;                                                                 \
    int frag = 0;                                                                    \
                                                                                     \
    /* Iterate one extra time (<= MAX) so that a chain of exactly                    \
     * MAX_IPV6_EXT_HEADERS extension headers still gets its trailing L4             \
     * protocol dispatched instead of being rejected. */                             \
    _Pragma("unroll")                                                                \
    for (int i = 0; i <= MAX_IPV6_EXT_HEADERS; i++) {                                \
        __u32 hdr_len = 8;                                                           \
        if (next == IP6_EXT_FRAGMENT) {                                              \
            struct ip6_frag_hdr *fh = cur;                                           \
            if (frag || (void *)(fh + 1) > data_end)                                 \
                return -1;                                                           \
            frag = IPV6_L4_FRAG;                                                     \
            n_ext++;                                                                 \
            if (bpf_ntohs(fh->frag_off) & IP6_FRAG_OFFSET) {                         \
                if (fh->nexthdr == IP6_EXT_FRAGMENT)                                 \
                    return -1;                                                       \
                return l4_off | (IP6_EXT_FRAGMENT << IPV6_L4_PROTO_SHIFT) | frag |   \
                       (n_ext << IPV6_L4_COUNT_SHIFT);                               \
            }                                                                        \
        } else if (next == IP6_EXT_HOPOPTS || next == IP6_EXT_ROUTING ||             \
                   next == IP6_EXT_DSTOPTS) {                                        \
            struct ipv6_ext_hdr *eh = cur;                                           \
            if ((void *)(eh + 1) > data_end)                                         \
                return -1;                                                           \
            hdr_len = ((__u32)eh->hdr_ext_len + 1) * 8;                              \
            n_ext++;                                                                 \
        } else {                                                                     \
            /* The upper layer. A first fragment is judged by its declared */        \
            /* length, not the frame's, as in ipv4_tiny_tcp_frag. */                 \
            __u32 need = next == IPPROTO_TCP ? sizeof(struct tcphdr)                 \
                       : next == IPPROTO_UDP ? sizeof(struct udphdr) : 0;            \
            if (frag && l4_off + need > sizeof(*ip6) + bpf_ntohs(ip6->payload_len))  \
                return -1;                                                           \
            return l4_off | ((__u32)next << IPV6_L4_PROTO_SHIFT) | frag |            \
                   (n_ext << IPV6_L4_COUNT_SHIFT);                                   \
        }                                                                            \
        if (i == MAX_IPV6_EXT_HEADERS)                                               \
            return -1; /* still an extension header past the limit: over-limit */    \
        next = ((struct ipv6_ext_hdr *)cur)->next_hdr;                               \
        cur += hdr_len;                                                              \
        l4_off += hdr_len;                                                           \
        if (cur > data_end)                                                          \
            return -1;                                                               \
    }                                                                                \
    return -1; /* unreachable, but keeps the verifier and compiler happy */          \
}

DEFINE_IPV6_L4_WALK(ipv6_l4_walk_xdp, struct xdp_md)
DEFINE_IPV6_L4_WALK(ipv6_l4_walk_skb, struct __sk_buff)

// parse_ipv6_l4_* unpack the walks; return 0, or -1 if the chain cannot be
// inspected. For a later fragment *l4_proto is IP6_EXT_FRAGMENT and *l4_hdr
// its Fragment header; *is_frag is set for every fragment, and *n_ext is the
// number of extension headers walked.
static __always_inline int parse_ipv6_l4_xdp(struct xdp_md *ctx, struct ipv6hdr *ip6, __u32 l3_off,
                                             __u8 *l4_proto, void **l4_hdr, __u8 *is_frag, __u8 *n_ext) {
    int l4 = ipv6_l4_walk_xdp(ctx, l3_off);
    if (l4 < 0)
        return -1;
    *l4_proto = (l4 >> IPV6_L4_PROTO_SHIFT) & 0xFF;
    *l4_hdr = (void *)ip6 + (l4 & IPV6_L4_OFF_MASK);
    *is_frag = (l4 & IPV6_L4_FRAG) != 0;
    *n_ext = (__u8)((l4 >> IPV6_L4_COUNT_SHIFT) & 0x7F);
    return 0;
}

static __always_inline int parse_ipv6_l4_skb(struct __sk_buff *ctx, struct ipv6hdr *ip6, __u32 l3_off,
                                             __u8 *l4_proto, void **l4_hdr, __u8 *is_frag, __u8 *n_ext) {
    int l4 = ipv6_l4_walk_skb(ctx, l3_off);
    if (l4 < 0)
        return -1;
    *l4_proto = (l4 >> IPV6_L4_PROTO_SHIFT) & 0xFF;
    *l4_hdr = (void *)ip6 + (l4 & IPV6_L4_OFF_MASK);
    *is_frag = (l4 & IPV6_L4_FRAG) != 0;
    *n_ext = (__u8)((l4 >> IPV6_L4_COUNT_SHIFT) & 0x7F);
    return 0;
}

// --- Shared XDP stages ---
//
// Checks return a CHECK_* verdict rather than an XDP action because host mode
// passes surviving packets to the local stack while scrub mode forwards them.
#define CHECK_CONTINUE 0
#define CHECK_DROP     1
#define CHECK_STOP     2 // header not inspectable; the caller picks the action

#define CONFIG_KEY_ICMP_LIMIT   0
#define CONFIG_KEY_MONITOR_MODE 1
#define CONFIG_KEY_UDP_LIMIT    2
#define CONFIG_KEY_BAD_FLAGS_OFF 12
#define CONFIG_KEY_ICMP6_ERR_LIMIT 16
#define DEFAULT_ICMP_LIMIT 100
#define DEFAULT_UDP_LIMIT  2500
#define DEFAULT_ICMP6_ERR_LIMIT 1000

static __always_inline int monitor_mode_enabled(void) {
    __u32 key = CONFIG_KEY_MONITOR_MODE;
    __u32 *monitor_mode = bpf_map_lookup_elem(&config_map, &key);
    return monitor_mode && *monitor_mode == 1;
}

static __always_inline __u32 config_limit(__u32 key, __u32 fallback) {
    __u32 *thresh = bpf_map_lookup_elem(&config_map, &key);
    if (thresh && *thresh > 0)
        return *thresh;
    return fallback;
}

static __always_inline int bad_flags_check_off(void) {
    __u32 key = CONFIG_KEY_BAD_FLAGS_OFF;
    __u32 *off = bpf_map_lookup_elem(&config_map, &key);
    return off && *off;
}

static __always_inline int is_vlan_proto(__u16 h_proto) {
    return h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD);
}

// *h_proto is still a VLAN EtherType when more tags are stacked than we parse;
// callers must fail closed on that.
static __always_inline int parse_eth_vlan(void *data, void *data_end, __u16 *h_proto, void **l3) {
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;

    __u16 proto = eth->h_proto;
    void *cursor = (void *)(eth + 1);

    #pragma unroll
    for (int i = 0; i < 3; i++) {
        if (is_vlan_proto(proto)) {
            struct vlan_hdr *vlan = cursor;
            if ((void *)(vlan + 1) > data_end)
                return -1;
            proto = vlan->h_vlan_encapsulated_proto;
            cursor = (void *)(vlan + 1);
        } else {
            break;
        }
    }

    *h_proto = proto;
    *l3 = cursor;
    return 0;
}

static __always_inline int source_allowlisted_v4(__u32 saddr) {
    struct lpm_key_v4 key = { .prefixlen = 32, .data = saddr };
    return bpf_map_lookup_elem(&allowlist_v4, &key) != NULL;
}

static __always_inline int source_allowlisted_v6(struct in6_addr *saddr) {
    struct lpm_key_v6 key;
    key.prefixlen = 128;
    __builtin_memcpy(key.data, saddr, 16);
    return bpf_map_lookup_elem(&allowlist_v6, &key) != NULL;
}

// Bytes cover the linear part of the frame only, as in scrub_count.
static __always_inline void count_policy_block(struct xdp_md *ctx, __u32 idx) {
    struct policy_counter *c = bpf_map_lookup_elem(&policy_block_stats, &idx);
    if (c) {
        c->packets++;
        c->bytes += ctx->data_end - ctx->data;
    }
}

// POLICY_MONITOR must also suppress drops by every later check, hence the
// pointer.
static __always_inline int check_policy_v4(struct xdp_md *ctx, __u32 saddr, __u64 now, int *is_monitor) {
    struct lpm_key_v4 key = { .prefixlen = 32, .data = saddr };
    struct policy_entry *policy = bpf_map_lookup_elem(&policy_v4, &key);
    if (!policy)
        return CHECK_CONTINUE;
    if (policy->action == POLICY_MONITOR) {
        *is_monitor = 1;
    } else if (policy->action == POLICY_BLOCK) {
        count_policy_block(ctx, POLICY_STATS_V4);
        emit_incident_v4(ctx, saddr, INCIDENT_POLICY_BLOCK, now);
        if (!*is_monitor) return CHECK_DROP;
    }
    return CHECK_CONTINUE;
}

static __always_inline int check_policy_v6(struct xdp_md *ctx, struct in6_addr *saddr, __u64 now, int *is_monitor) {
    struct lpm_key_v6 key;
    key.prefixlen = 128;
    __builtin_memcpy(key.data, saddr, 16);
    struct policy_entry *policy = bpf_map_lookup_elem(&policy_v6, &key);
    if (!policy)
        return CHECK_CONTINUE;
    if (policy->action == POLICY_MONITOR) {
        *is_monitor = 1;
    } else if (policy->action == POLICY_BLOCK) {
        count_policy_block(ctx, POLICY_STATS_V6);
        emit_incident_v6(ctx, saddr, INCIDENT_POLICY_BLOCK, now);
        if (!*is_monitor) return CHECK_DROP;
    }
    return CHECK_CONTINUE;
}

// The value is the block's start time, which block GC expires on: read only.
static __always_inline int check_blocked_v4(struct xdp_md *ctx, __u32 saddr, __u64 now, int is_monitor) {
    __u64 *val = bpf_map_lookup_elem(&blocked_ips, &saddr);
    if (!val)
        return CHECK_CONTINUE;
    emit_incident_v4(ctx, saddr, INCIDENT_BLOCKED_IP, now);
    if (!is_monitor) return CHECK_DROP;
    return CHECK_CONTINUE;
}

static __always_inline int check_blocked_v6(struct xdp_md *ctx, struct in6_addr *saddr, __u64 now, int is_monitor) {
    __u64 *val = bpf_map_lookup_elem(&blocked_ips_v6, saddr);
    if (!val)
        return CHECK_CONTINUE;
    emit_incident_v6(ctx, saddr, INCIDENT_BLOCKED_IP, now);
    if (!is_monitor) return CHECK_DROP;
    return CHECK_CONTINUE;
}

static __always_inline int check_l4_v4(struct xdp_md *ctx, struct iphdr *ip, void *data_end,
                                       __u32 saddr, __u64 now, int is_monitor, const int scrub) {
    __u32 hash = 0;
    if (scrub)
        hash = hash_mix(hash_mix(scrub_hash_keys[0], 1, ip->protocol), 2, saddr) >> 32;
    if (ip->protocol == IPPROTO_ICMP) {
        __u32 limit = config_limit(CONFIG_KEY_ICMP_LIMIT, DEFAULT_ICMP_LIMIT);
        __u8 first_trip = 0;
        if (check_rate_limit(&icmp_rates, &saddr, limit, now, &first_trip, scrub, hash)) {
            if (first_trip)
                emit_incident_v4(ctx, saddr, INCIDENT_ICMP_RATE, now);
            if (!is_monitor) return CHECK_DROP;
        }
    }

    if (ip->protocol == IPPROTO_UDP) {
        int is_frag = (ip->frag_off & bpf_htons(IP_MF | IP_OFFSET)) != 0;
        if (is_frag && udp_frag_mode() == UDP_FRAG_MODE_DROP) {
            // Legacy hard-drop path. Still budget-limited; prefer RATE mode
            // on low-MTU/VPN paths where fragmentation is legitimate.
            emit_incident_v4(ctx, saddr, INCIDENT_UDP_FRAG, now);
            if (!is_monitor) return CHECK_DROP;
        }

        // Rate Limit UDP (covers non-frag and RATE-mode fragments)
        __u32 limit = config_limit(CONFIG_KEY_UDP_LIMIT, DEFAULT_UDP_LIMIT);
        __u8 first_trip = 0;
        if (check_rate_limit(&udp_rates, &saddr, limit, now, &first_trip, scrub, hash)) {
            if (first_trip) {
                // Prefer udp_frag label when the trip was on fragmented UDP
                // so operators can still see fragment pressure under RATE mode.
                __u8 reason = is_frag ? INCIDENT_UDP_FRAG : INCIDENT_UDP_RATE;
                emit_incident_v4(ctx, saddr, reason, now);
            }
            if (!is_monitor) return CHECK_DROP;
        }
    }

    if (ipv4_tiny_tcp_frag(ip)) {
        emit_incident_v4(ctx, saddr, INCIDENT_MALFORMED, now);
        return is_monitor ? CHECK_STOP : CHECK_DROP;
    }

    if (ip->protocol == IPPROTO_TCP) {
        if (ip->frag_off & bpf_htons(IP_OFFSET))
            return CHECK_STOP;
        struct tcphdr *tcp = ipv4_tcp_header(ip, data_end);
        if (!tcp) return CHECK_STOP;
        int scan_type = check_tcp_flags(tcp);
        if (scan_type != BAD_FLAGS_NONE && !bad_flags_check_off()) {
            // An update of an existing LRU key still takes a fresh node and
            // the LRU lock, so a repeat scan only refreshes last_seen, at most
            // once per BAD_FLAGS_REFRESH_NS. A changed scan replaces the
            // whole record: in-place multi-field writes could leave
            // userspace (or racing CPUs) a torn record.
            __u32 flags_raw = tcp_flags_raw(tcp);
            struct bad_flags_info *cur = bpf_map_lookup_elem(&bad_flags, &saddr);
            if (cur && cur->scan_type == scan_type && cur->flags_raw == flags_raw) {
                if (now > cur->last_seen + BAD_FLAGS_REFRESH_NS)
                    cur->last_seen = now;
            } else {
                struct bad_flags_info info = {};
                info.last_seen = now;
                info.scan_type = scan_type;
                info.flags_raw = flags_raw;
                bpf_map_update_elem(&bad_flags, &saddr, &info, BPF_ANY);
            }
            emit_incident_v4(ctx, saddr, INCIDENT_BAD_FLAGS, now);
            if (!is_monitor) return CHECK_DROP;
        }
    }

    return CHECK_CONTINUE;
}

// l4_proto, l4_hdr and is_frag come from parse_ipv6_l4.
// ICMPv6 MLD (130-132, 143) must originate from a link-local address
// (fe80::/10) or the unspecified address (::) to qualify for the exemption.
// RFC 4291 reserves fc00::/7; fe80::/10 is fe80 through febf.
static __always_inline int icmp6_mld_source_ok(struct in6_addr *saddr) {
    __be32 w0 = saddr->in6_u.u6_addr32[0];
    return w0 == 0 ||
           (bpf_ntohl(w0) & 0xffc00000) == 0xfe800000;
}

static __always_inline int check_l4_v6(struct xdp_md *ctx, __u8 l4_proto, void *l4_hdr, int is_frag, void *data_end,
                                       struct in6_addr *saddr, __u64 now, __u8 hop_limit, int is_monitor, const int scrub) {
    // DROP mode hard-drops every IPv6 fragment. RATE mode checks fragments like
    // any other packet, so low-MTU paths are not unconditionally blackholed.
    if (is_frag && udp_frag_mode() == UDP_FRAG_MODE_DROP) {
        emit_incident_v6(ctx, saddr, INCIDENT_UDP_FRAG, now);
        if (!is_monitor) return CHECK_DROP;
    }

    // A later fragment carries no L4 header, only the first header behind its
    // Fragment header, which is a hint: the receiver uses the first fragment's.
    __u8 rate_proto = l4_proto;
    if (l4_proto == IP6_EXT_FRAGMENT) {
        struct ip6_frag_hdr *fh = l4_hdr;
        if ((void *)(fh + 1) > data_end) return CHECK_STOP;
        rate_proto = fh->nexthdr;
        // Starts inside the TCP header; see ipv4_tiny_tcp_frag.
        if (rate_proto == IPPROTO_TCP &&
            (bpf_ntohs(fh->frag_off) & IP6_FRAG_OFFSET) < sizeof(struct tcphdr)) {
            emit_incident_v6(ctx, saddr, INCIDENT_MALFORMED, now);
            return is_monitor ? CHECK_STOP : CHECK_DROP;
        }
        // The protocol sits behind headers only the first fragment has. Hold
        // it to the UDP limit rather than let it pass uncounted.
        if (rate_proto == IP6_EXT_HOPOPTS || rate_proto == IP6_EXT_ROUTING ||
            rate_proto == IP6_EXT_DSTOPTS)
            rate_proto = IPPROTO_UDP;
    }

    __u32 hash = 0;
    // Fragments of a UDP packet share the hash of whole ones.
    if (scrub)
        hash = hash_v6(hash_mix(scrub_hash_keys[0], 1, rate_proto == IPPROTO_ICMPV6 ? IPPROTO_ICMPV6 : IPPROTO_UDP),
                       2, saddr) >> 32;
    if (rate_proto == IPPROTO_ICMPV6) {
        // Host-mode exemptions, all type- and field-gated (review feedback on
        // PR #185): the previous type-only exemption let any source send
        // unlimited, uncounted ND/MLD/error traffic by spoofing the type
        // byte. Now:
        //   - ND (133-137) is exempt only with hop limit 255 (RFC 4861 6.1.1);
        //   - MLD (130-132, 143) is exempt only with hop limit 1 from a
        //     link-local or unspecified source (RFC 3810 11 / RFC 4291);
        //   - errors (1-4) are no longer exempt; they carry path/PMTU state,
        //     so they get their own counted rate limit
        //     (CONFIG_KEY_ICMP6_ERR_LIMIT, default 1000 pps) instead of
        //     silently bypassing the shared ICMP limit;
        //   - scrub mode keeps no exemption at all: forwarded traffic through
        //     the scrubber must not bypass rate limiting.
        // A fragment carries no readable ICMPv6 type (RFC 6980 forbids
        // fragmenting ND anyway), so it stays rate limited.
        int icmp_exempt = 0;
        if (!is_frag && !scrub && l4_proto == IPPROTO_ICMPV6) {
            // Require the full minimal ICMPv6 header (type, code, checksum)
            // before exempting; a one-byte truncated type must not bypass
            // the rate limiter.
            __u8 *icmp_hdr = l4_hdr;
            if ((void *)(icmp_hdr + 4) <= data_end) {
                __u8 type = icmp_hdr[0];
                if (type >= 133 && type <= 137) {
                    icmp_exempt = hop_limit == 255;
                } else if ((type >= 130 && type <= 132) || type == 143) {
                    icmp_exempt = hop_limit == 1 && icmp6_mld_source_ok(saddr);
                }
            }
        }
        if (!icmp_exempt) {
            if (l4_proto == IPPROTO_ICMPV6 && !is_frag && !scrub) {
                // Errors (1-4) and the remaining informational types keep the
                // shared threshold only when they matched the old blanket
                // exemption above; everything else stays rate limited on it.
                __u8 *icmp_hdr = l4_hdr;
                if ((void *)(icmp_hdr + 4) <= data_end && icmp_hdr[0] >= 1 && icmp_hdr[0] <= 4) {
                    __u32 err_limit = config_limit(CONFIG_KEY_ICMP6_ERR_LIMIT, DEFAULT_ICMP6_ERR_LIMIT);
                    __u8 first_trip = 0;
                    if (check_rate_limit(&icmp_rates_v6, saddr, err_limit, now, &first_trip, scrub, hash)) {
                        if (first_trip)
                            emit_incident_v6(ctx, saddr, INCIDENT_ICMP_RATE, now);
                        if (!is_monitor) return CHECK_DROP;
                    }
                    // Counted under the error limit; skip the shared limit.
                    return CHECK_CONTINUE;
                }
            }
            __u32 limit = config_limit(CONFIG_KEY_ICMP_LIMIT, DEFAULT_ICMP_LIMIT); // Shared threshold
            __u8 first_trip = 0;
            if (check_rate_limit(&icmp_rates_v6, saddr, limit, now, &first_trip, scrub, hash)) {
                if (first_trip)
                    emit_incident_v6(ctx, saddr, INCIDENT_ICMP_RATE, now);
                if (!is_monitor) return CHECK_DROP;
            }
        }
    }

    if (rate_proto == IPPROTO_UDP) {
        __u32 limit = config_limit(CONFIG_KEY_UDP_LIMIT, DEFAULT_UDP_LIMIT); // Shared threshold
        __u8 first_trip = 0;
        if (check_rate_limit(&udp_rates_v6, saddr, limit, now, &first_trip, scrub, hash)) {
            if (first_trip)
                emit_incident_v6(ctx, saddr, is_frag ? INCIDENT_UDP_FRAG : INCIDENT_UDP_RATE, now);
            if (!is_monitor) return CHECK_DROP;
        }
    }

    // TCP flag check, on the L4 header located past any extension headers
    if (l4_proto == IPPROTO_TCP) {
        struct tcphdr *tcp = l4_hdr;
        if ((void *)(tcp + 1) > data_end) return CHECK_STOP;
        int scan_type = check_tcp_flags(tcp);
        if (scan_type != BAD_FLAGS_NONE && !bad_flags_check_off()) {
            // Refresh in place only for an identical repeat scan, as for IPv4.
            __u32 flags_raw = tcp_flags_raw(tcp);
            struct bad_flags_info *cur = bpf_map_lookup_elem(&bad_flags_v6, saddr);
            if (cur && cur->scan_type == scan_type && cur->flags_raw == flags_raw) {
                if (now > cur->last_seen + BAD_FLAGS_REFRESH_NS)
                    cur->last_seen = now;
            } else {
                struct bad_flags_info info = {};
                info.last_seen = now;
                info.scan_type = scan_type;
                info.flags_raw = flags_raw;
                bpf_map_update_elem(&bad_flags_v6, saddr, &info, BPF_ANY);
            }
            emit_incident_v6(ctx, saddr, INCIDENT_BAD_FLAGS, now);
            if (!is_monitor) return CHECK_DROP;
        }
    }

    return CHECK_CONTINUE;
}

// --- XDP Program ---

SEC("xdp")
int xdp_filter(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    __u16 h_proto = 0;
    void *cursor = data;
    if (parse_eth_vlan(data, data_end, &h_proto, &cursor) < 0)
        return XDP_PASS;

    int is_monitor = monitor_mode_enabled();

    // Frame stacked deeper than the tags we parse: h_proto is still a VLAN
    // ethertype, so neither the IPv4 nor IPv6 branch below would match and the
    // frame would fall through to XDP_PASS uninspected. Fail closed - we cannot
    // see its L3/L4 to enforce on it - while honoring monitor/dry-run mode.
    if (is_vlan_proto(h_proto)) {
        if (!is_monitor)
            return XDP_DROP;
    }

    if (h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = cursor;
        if ((void *)(ip + 1) > data_end)
            return XDP_PASS;

        __u64 now = bpf_ktime_get_ns();
        // Copy to stack to ensure alignment and safety
        __u32 saddr = ip->saddr;

        // 0. AllowList Check
        if (source_allowlisted_v4(saddr))
            return XDP_PASS;

        // 0.5 Policy Engine Check (per-CIDR operator override)
        if (check_policy_v4(ctx, saddr, now, &is_monitor) == CHECK_DROP)
            return XDP_DROP;

        // 1. Blocked IP Check
        if (check_blocked_v4(ctx, saddr, now, is_monitor) == CHECK_DROP)
            return XDP_DROP;

        if (check_l4_v4(ctx, ip, data_end, saddr, now, is_monitor, 0) == CHECK_DROP)
            return XDP_DROP;

    } else if (h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = cursor;
        if ((void *)(ip6 + 1) > data_end)
            return XDP_PASS;

        struct in6_addr saddr = ip6->saddr;
        __u64 now = bpf_ktime_get_ns();

        // 0. AllowList Check
        if (source_allowlisted_v6(&saddr))
            return XDP_PASS;

        // 0.5 Policy Engine Check (per-CIDR operator override)
        if (check_policy_v6(ctx, &saddr, now, &is_monitor) == CHECK_DROP)
            return XDP_DROP;

        if (check_blocked_v6(ctx, &saddr, now, is_monitor) == CHECK_DROP)
            return XDP_DROP;

        // Resolve the true upper-layer protocol behind any IPv6 extension
        // headers. Dispatching on ip6->nexthdr alone lets a single extension
        // header (e.g. Hop-by-Hop) hide the real L4 protocol and bypass every
        // check below, so all L4 decisions run off this walk.
        __u8 l4_proto = 0;
        void *l4_hdr = (void *)(ip6 + 1);
        __u8 is_frag = 0;
        __u8 n_ext = 0;
        if (parse_ipv6_l4_xdp(ctx, ip6, cursor - data, &l4_proto, &l4_hdr, &is_frag, &n_ext) < 0) {
            // Extension-header chain truncated or longer than we walk: we
            // cannot locate L4 to enforce on it. Fail closed in enforcement
            // (drop) rather than fail open, mirroring the deep-VLAN policy
            // above, while honoring monitor/dry-run mode.
            emit_incident_v6(ctx, &saddr, INCIDENT_MALFORMED, now);
            if (!is_monitor) return XDP_DROP;
            return XDP_PASS;
        }

        if (check_l4_v6(ctx, l4_proto, l4_hdr, is_frag, data_end, &saddr, now, ip6->hop_limit, is_monitor, 0) == CHECK_DROP)
            return XDP_DROP;
    }

    return XDP_PASS;
}

// --- Scrub mode ---
//
// xdp_scrub runs on the outside port of a scrub node. Everything arriving there
// was redirected by the edge for a protected destination, so surviving packets
// are forwarded out of the inside port instead of being delivered locally.
// Whatever the fast path cannot forward correctly is handed to the kernel
// (XDP_PASS), which resolves neighbours, sends ICMP errors and forwards it.

#define AF_INET  2
#define AF_INET6 10
#ifndef ETH_ALEN
#define ETH_ALEN 6
#endif

// scrub_stats layout; pkg/collector/ebpf/scrub.go mirrors it.
#define SCRUB_FAMILY_V4    0
#define SCRUB_FAMILY_V6    1
#define SCRUB_FAMILY_OTHER 2
#define SCRUB_FAMILIES     3

#define SCRUB_VERDICT_FORWARD 0
#define SCRUB_VERDICT_DROP    1
#define SCRUB_VERDICT_SLOW    2
#define SCRUB_VERDICT_LOCAL   3
#define SCRUB_VERDICTS        4

#define SCRUB_SLOW_NO_NEIGH     0
#define SCRUB_SLOW_TTL          1
#define SCRUB_SLOW_MTU          2
#define SCRUB_SLOW_FIB_FAIL     3
#define SCRUB_SLOW_EGRESS_OTHER 4
#define SCRUB_SLOW_VLAN         5
#define SCRUB_SLOW_MALFORMED    6
#define SCRUB_SLOW_NOT_FWDED    7
#define SCRUB_SLOW_IP_OPTIONS   8
#define SCRUB_SLOW_REASONS      9

#define SCRUB_SLOW_BASE    (SCRUB_VERDICTS * SCRUB_FAMILIES)
#define SCRUB_SLOW_LIMITED (SCRUB_SLOW_BASE + SCRUB_SLOW_REASONS)
#define SCRUB_STATS_SIZE   (SCRUB_SLOW_LIMITED + 1)

#define CONFIG_KEY_SCRUB_SLOW_PPS 5

// Tables userspace knows to be empty, whose lookups xdp_scrub skips. A clear
// bit means "look it up": userspace clears a bit before the first insert and
// sets it only once the table is empty, so a stale or missing value costs a
// lookup, never a match. pkg/collector/ebpf/empty.go mirrors the bits.
#define CONFIG_KEY_SCRUB_EMPTY    13
#define SCRUB_EMPTY_ALLOWLIST_V4  (1 << 0)
#define SCRUB_EMPTY_ALLOWLIST_V6  (1 << 1)
#define SCRUB_EMPTY_POLICY_V4     (1 << 2)
#define SCRUB_EMPTY_POLICY_V6     (1 << 3)
#define SCRUB_EMPTY_BLOCKED_V4    (1 << 4)
#define SCRUB_EMPTY_BLOCKED_V6    (1 << 5)
#define SCRUB_EMPTY_RULES_V4      (1 << 6)
#define SCRUB_EMPTY_RULES_V6      (1 << 7)

// Where the live rules are. Each family has two sets of a host table and a
// prefix trie; userspace fills the idle set and then writes this word, so a
// packet, which reads it once, never sees a mix. Written by SwapRules in
// pkg/collector/ebpf/rules.go only.
#define CONFIG_KEY_SCRUB_RULES     14
#define SCRUB_RULES_NO_HOSTS_V4    (1 << 0)
#define SCRUB_RULES_NO_HOSTS_V6    (1 << 1)
#define SCRUB_RULES_NO_PREFIXES_V4 (1 << 2)
#define SCRUB_RULES_NO_PREFIXES_V6 (1 << 3)
#define SCRUB_RULES_SET_SHIFT_V4   4
#define SCRUB_RULES_SET_SHIFT_V6   5

// Set by the loader: 2^n - 1 to sample one in 2^n, 0 (the default) for all.
// Handshakes are picked by a seeded 4-tuple hash, so a SYN and its ACK agree
// on every CPU and a sender cannot tell which of its tuples are tracked.
// Fingerprints of dropped packets have a rate of their own.
volatile const __u32 scrub_hs_sample_mask = 0;
volatile const __u32 scrub_fp_sample_mask = 0;
volatile const __u32 scrub_fp_drop_sample_mask = 0;

// Set by the loader: up to how many (sampled) SYNs per rate_gate window a
// source counts as quiet, 0 to treat none as quiet, and for how many windows
// after its last busy one an ACK still looks for its handshake.
volatile const __u32 scrub_hs_gate = 0;
volatile const __u32 scrub_hs_gate_windows = 0;

struct scrub_counter {
    __u64 packets;
    __u64 bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, SCRUB_STATS_SIZE);
    __type(key, __u32);
    __type(value, struct scrub_counter);
} scrub_stats SEC(".maps");

// Keyed by ifindex so the FIB result can be checked before the packet is
// rewritten: a route out of any other port must take the kernel path.
struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP_HASH);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u32);
} tx_ports SEC(".maps");

// LOCAL_ADDRS_MAX is mirrored by the capacity check in SyncLocalAddrs.
#define LOCAL_ADDRS_MAX 4096

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, LOCAL_ADDRS_MAX);
    __type(key, __u32);
    __type(value, __u8);
} local_addrs_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, LOCAL_ADDRS_MAX);
    __type(key, struct in6_addr);
    __type(value, __u8);
} local_addrs_v6 SEC(".maps");

// Per-CPU one-second window over packets handed to the kernel.
struct scrub_slow_window {
    __u64 start_ns;
    __u64 count;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct scrub_slow_window);
} scrub_slow_budget SEC(".maps");

// Bytes cover only the linear part of the frame: bpf_xdp_get_buff_len, which
// would include multi-buffer fragments, needs 5.18 and scrub mode supports
// 5.15, so jumbo/multi-buffer frames are undercounted.
static __always_inline int scrub_count(struct xdp_md *ctx, __u32 idx, int action) {
    struct scrub_counter *c = bpf_map_lookup_elem(&scrub_stats, &idx);
    if (c) {
        c->packets++;
        c->bytes += ctx->data_end - ctx->data;
    }
    return action;
}

static __always_inline __u32 scrub_empty_tables(void) {
    __u32 key = CONFIG_KEY_SCRUB_EMPTY;
    __u32 *v = bpf_map_lookup_elem(&config_map, &key);
    return v ? *v : 0;
}

// What the policy and block tables say about a source. Possibly looked up
// before the rule walk, but only applied after it: a PASS rule overrides both.
#define SCRUB_SRC_POLICY_BLOCK 1
#define SCRUB_SRC_BLOCKED      2

static __always_inline int scrub_src_lookup_v4(__u32 saddr, __u32 empty, int *is_monitor) {
    int hit = 0;
    if (!(empty & SCRUB_EMPTY_POLICY_V4)) {
        struct lpm_key_v4 key = { .prefixlen = 32, .data = saddr };
        struct policy_entry *policy = bpf_map_lookup_elem(&policy_v4, &key);
        if (policy && policy->action == POLICY_MONITOR)
            *is_monitor = 1;
        else if (policy && policy->action == POLICY_BLOCK)
            hit = SCRUB_SRC_POLICY_BLOCK;
    }
    if (hit && !*is_monitor)
        return hit;
    if (!(empty & SCRUB_EMPTY_BLOCKED_V4) && bpf_map_lookup_elem(&blocked_ips, &saddr))
        hit |= SCRUB_SRC_BLOCKED;
    return hit;
}

// key is the source's /128, which the caller has on its stack anyway: the
// stack of this call chain is close to the verifier's 512-byte limit.
static __always_inline int scrub_src_lookup_v6(struct lpm_key_v6 *key, __u32 empty, int *is_monitor) {
    int hit = 0;
    if (!(empty & SCRUB_EMPTY_POLICY_V6)) {
        struct policy_entry *policy = bpf_map_lookup_elem(&policy_v6, key);
        if (policy && policy->action == POLICY_MONITOR)
            *is_monitor = 1;
        else if (policy && policy->action == POLICY_BLOCK)
            hit = SCRUB_SRC_POLICY_BLOCK;
    }
    if (hit && !*is_monitor)
        return hit;
    if (!(empty & SCRUB_EMPTY_BLOCKED_V6) && bpf_map_lookup_elem(&blocked_ips_v6, key->data))
        hit |= SCRUB_SRC_BLOCKED;
    return hit;
}

// Counts and reports a source hit. The caller drops the packet unless the
// source is monitored.
static __always_inline void scrub_src_report_v4(struct xdp_md *ctx, __u32 saddr, int hit, __u64 now) {
    if (hit & SCRUB_SRC_POLICY_BLOCK) {
        count_policy_block(ctx, POLICY_STATS_V4);
        emit_incident_v4(ctx, saddr, INCIDENT_POLICY_BLOCK, now);
    }
    if (hit & SCRUB_SRC_BLOCKED)
        emit_incident_v4(ctx, saddr, INCIDENT_BLOCKED_IP, now);
}

static __always_inline void scrub_src_report_v6(struct xdp_md *ctx, struct in6_addr *saddr, int hit, __u64 now) {
    if (hit & SCRUB_SRC_POLICY_BLOCK) {
        count_policy_block(ctx, POLICY_STATS_V6);
        emit_incident_v6(ctx, saddr, INCIDENT_POLICY_BLOCK, now);
    }
    if (hit & SCRUB_SRC_BLOCKED)
        emit_incident_v6(ctx, saddr, INCIDENT_BLOCKED_IP, now);
}

// scrub_slow_over_limit enforces -scrub-slow-path-pps so floods that force the
// slow path (TTL 1, oversize DF, random destinations in connected subnets)
// cannot overwhelm the kernel or its neighbour table.
static __always_inline int scrub_slow_over_limit(void) {
    __u32 limit = 0;
    __u32 key = CONFIG_KEY_SCRUB_SLOW_PPS;
    __u32 *cfg = bpf_map_lookup_elem(&config_map, &key);
    if (cfg)
        limit = *cfg;
    if (limit == 0)
        return 0;

    __u32 zero = 0;
    struct scrub_slow_window *w = bpf_map_lookup_elem(&scrub_slow_budget, &zero);
    if (!w)
        return 0;
    __u64 now = bpf_ktime_get_ns();
    if (now - w->start_ns >= 1000000000ULL) {
        w->start_ns = now;
        w->count = 0;
    }
    w->count++;
    return w->count > limit;
}

static __always_inline int scrub_verdict(struct xdp_md *ctx, __u32 verdict, __u32 family, int action) {
    return scrub_count(ctx, verdict * SCRUB_FAMILIES + family, action);
}

// VLAN-tagged traffic is exempt from the slow-path limit: on a trunked outside
// port all of it takes the slow path by design.
static __always_inline int scrub_slow_path(struct xdp_md *ctx, __u32 reason, __u32 family, int is_monitor) {
    scrub_count(ctx, SCRUB_SLOW_BASE + reason, 0);
    if (reason != SCRUB_SLOW_VLAN && scrub_slow_over_limit()) {
        scrub_count(ctx, SCRUB_SLOW_LIMITED, 0);
        if (!is_monitor)
            return scrub_verdict(ctx, SCRUB_VERDICT_DROP, family, XDP_DROP);
    }
    return scrub_verdict(ctx, SCRUB_VERDICT_SLOW, family, XDP_PASS);
}

// A frame we cannot parse cannot be forwarded either, so monitor mode hands it
// to the kernel instead.
static __always_inline int scrub_malformed(struct xdp_md *ctx, __u32 family, int is_monitor) {
    if (is_monitor)
        return scrub_slow_path(ctx, SCRUB_SLOW_MALFORMED, family, is_monitor);
    return scrub_verdict(ctx, SCRUB_VERDICT_DROP, family, XDP_DROP);
}

static __always_inline int scrub_fib_slow_path(struct xdp_md *ctx, int rc, __u32 family, int is_monitor) {
    switch (rc) {
    case BPF_FIB_LKUP_RET_NO_NEIGH:
        return scrub_slow_path(ctx, SCRUB_SLOW_NO_NEIGH, family, is_monitor);
    case BPF_FIB_LKUP_RET_FRAG_NEEDED:
        return scrub_slow_path(ctx, SCRUB_SLOW_MTU, family, is_monitor);
    case BPF_FIB_LKUP_RET_NOT_FWDED:
    case BPF_FIB_LKUP_RET_FWD_DISABLED:
        // The kernel will not forward it: forwarding is off on the ingress
        // port (a misconfiguration that blackholes transit traffic), or it is
        // for a local address not yet synced into local_addrs.
        return scrub_slow_path(ctx, SCRUB_SLOW_NOT_FWDED, family, is_monitor);
    default:
        return scrub_slow_path(ctx, SCRUB_SLOW_FIB_FAIL, family, is_monitor);
    }
}

// Replies bypass scrub nodes, so the SYN-ACK is never seen: a handshake counts
// as complete once the client's first ACK for the 4-tuple passes. Userspace
// reports entries left open past -handshake-timeout, as in host mode.
#define SCRUB_HS_NONE  0
#define SCRUB_HS_OPEN  1
#define SCRUB_HS_CLOSE 2

struct scrub_hs {
    __u16 op;
    __u16 tune;             // rule_tune.hs_gate of the destination
    __u32 gate;             // hash of the source, for its rate_gate slot; bit 0: SCRUB_HS_ALWAYS
    __u64 now;
    union {
        struct tcp_session_key v4;
        struct tcp_session_key_v6 v6;
    } key;
};

static __always_inline __u32 scrub_hs_op(struct tcphdr *tcp) {
    if (tcp->syn && !tcp->ack)
        return SCRUB_HS_OPEN;
    // An RST|ACK aborts the connection; only a plain ACK counts as the
    // client completing the handshake.
    if (tcp->ack && !tcp->syn && !tcp->rst)
        return SCRUB_HS_CLOSE;
    return SCRUB_HS_NONE;
}

// One in SCRUB_HS_QUIET_SAMPLE handshakes is tracked however quiet its source
// is, so that a flood from many sources sending little each still shows.
#define SCRUB_HS_QUIET_SAMPLE 16
#define SCRUB_HS_ALWAYS       1

// Fills in what depends on the 4-tuple hash, of which addrs is the part for the
// addresses. Returns 0 if sampling leaves the handshake out.
static __always_inline int scrub_hs_select(struct scrub_hs *hs, __u64 addrs, __u64 source, struct tcphdr *tcp) {
    __u32 h = hash_mix(addrs, 1, ((__u32)tcp->source << 16) | tcp->dest) >> 32;
    if (h & scrub_hs_sample_mask)
        return 0;
    // scrub_hs_sample_mask takes at most the low 10 bits.
    hs->gate = (__u32)(source >> 32) & ~SCRUB_HS_ALWAYS;
    if (((h >> 10) & (SCRUB_HS_QUIET_SAMPLE - 1)) == 0)
        hs->gate |= SCRUB_HS_ALWAYS;
    return 1;
}

// Whether handshakes need their hash, for sampling or the gate.
static __always_inline int scrub_hs_selective(struct scrub_hs *hs) {
    return scrub_hs_sample_mask || scrub_hs_gate || hs->tune > 1;
}

static __always_inline void scrub_hs_prepare_v4(struct scrub_hs *hs, struct iphdr *ip, void *data_end, __u64 now) {
    // Later fragments carry payload where the TCP header would be.
    if (ip->protocol != IPPROTO_TCP || (ip->frag_off & bpf_htons(IP_OFFSET)))
        return;
    struct tcphdr *tcp = ipv4_tcp_header(ip, data_end);
    if (!tcp)
        return;
    if (scrub_hs_selective(hs) &&
        !scrub_hs_select(hs, hash_mix(hash_mix(scrub_hash_keys[0], 2, ip->saddr), 3, ip->daddr),
                         hash_mix(hash_mix(scrub_hash_keys[0], 1, IPPROTO_TCP), 2, ip->saddr), tcp))
        return;
    hs->op = scrub_hs_op(tcp);
    hs->now = now;
    hs->key.v4.saddr = ip->saddr;
    hs->key.v4.daddr = ip->daddr;
    hs->key.v4.sport = tcp->source;
    hs->key.v4.dport = tcp->dest;
}

static __always_inline void scrub_hs_prepare_v6(struct scrub_hs *hs, struct ipv6hdr *ip6, void *l4_hdr,
                                                void *data_end, __u64 now) {
    struct tcphdr *tcp = l4_hdr;
    if ((void *)(tcp + 1) > data_end)
        return;
    if (scrub_hs_selective(hs) &&
        !scrub_hs_select(hs, hash_v6(hash_v6(scrub_hash_keys[0], 2, &ip6->saddr), 6, &ip6->daddr),
                         hash_v6(hash_mix(scrub_hash_keys[0], 1, IPPROTO_TCP), 2, &ip6->saddr), tcp))
        return;
    hs->op = scrub_hs_op(tcp);
    hs->now = now;
    hs->key.v6.saddr = ip6->saddr;
    hs->key.v6.daddr = ip6->daddr;
    hs->key.v6.sport = tcp->source;
    hs->key.v6.dport = tcp->dest;
}

// A SYN flood from random sources would insert into (and evict from) the
// handshake map on every packet, for sources that each send one or two. SYNs
// therefore pass the rate gate first; TCP hashes to other slots than the same
// source's UDP or ICMP. A source over gate in this window or the last is busy,
// and one that keeps going is missed only for its first few SYNs.
static __always_inline int scrub_hs_gate_open(struct scrub_hs *hs, __u32 gate) {
    struct rate_gate_slot *slot = rate_gate_slot(hs->gate, hs->now);
    if (!slot)
        return 1;
    int busy = rate_gate_tracked(slot, hs->now);
    if (!rate_gate_over(slot, gate))
        return busy || (hs->gate & SCRUB_HS_ALWAYS);
    // Marked before the handshake is inserted, so its ACK cannot overtake.
    rate_gate_set_tracked(slot, hs->now);
    return 1;
}

// Whether the handshake may be in the map. Erring towards yes only costs a
// lookup; a wrong no would report a finished handshake as incomplete.
static __always_inline int scrub_hs_maybe_tracked(struct scrub_hs *hs) {
    if (hs->gate & SCRUB_HS_ALWAYS)
        return 1;
    __u32 idx = hs->gate >> (32 - RATE_GATE_BITS);
    struct rate_gate_slot *slot = bpf_map_lookup_elem(&rate_gate, &idx);
    if (!slot)
        return 1;
    __u32 mark = slot->state >> 16;
    return mark && ((rate_gate_mark(hs->now) - mark) & 0x7FFF) <= scrub_hs_gate_windows;
}

// Opening waits for the redirect so a SYN the node dropped or left to the
// kernel is never blamed on the client; closing happens for every ACK that
// passed the checks, including ones the kernel forwards, since a close can
// never blame anyone.
static __always_inline void scrub_hs_open(void *map, struct scrub_hs *hs) {
    if (hs->op != SCRUB_HS_OPEN)
        return;
    __u32 gate = hs->tune ? hs->tune - 1 : scrub_hs_gate;
    // Tuned to track all under a gate of the node's own, sources are not marked:
    // a flood would mark the slots that every destination and the UDP and ICMP
    // limits share. If the rule goes before the ACK arrives, the few handshakes
    // that a quiet source has in flight count as incomplete.
    if ((gate && !scrub_hs_gate_open(hs, gate)) || bpf_map_lookup_elem(map, &hs->key))
        return;
    struct handshake_status status = {};
    status.begin_time = hs->now;
    bpf_map_update_elem(map, &hs->key, &status, BPF_NOEXIST);
}

static __always_inline void scrub_hs_close(void *map, struct scrub_hs *hs) {
    // Handshakes from before a TUNE rule came were tracked without a mark, so
    // its destination always gets the lookup.
    if (hs->op != SCRUB_HS_CLOSE || (scrub_hs_gate && !hs->tune && !scrub_hs_maybe_tracked(hs)))
        return;
    // Lookup first: the lockless lookup misses for almost every ACK, while an
    // LRU delete takes a bucket lock on each call.
    if (bpf_map_lookup_elem(map, &hs->key))
        bpf_map_delete_elem(map, &hs->key);
}

// Called once bpf_redirect_map has accepted fib->ifindex: the helper only
// records the target, so the frame can still be rewritten before returning.
static __always_inline int scrub_redirect(struct xdp_md *ctx, struct ethhdr *eth,
                                          struct bpf_fib_lookup *fib, __u32 family, struct scrub_hs *hs) {
    __builtin_memcpy(eth->h_dest, fib->dmac, ETH_ALEN);
    __builtin_memcpy(eth->h_source, fib->smac, ETH_ALEN);
    if (family == SCRUB_FAMILY_V4)
        scrub_hs_open(&scrub_handshakes, hs);
    else
        scrub_hs_open(&scrub_handshakes_v6, hs);
    return scrub_verdict(ctx, SCRUB_VERDICT_FORWARD, family, XDP_REDIRECT);
}

static __always_inline void ip_decrease_ttl(struct iphdr *ip) {
    __u32 check = (__u32)ip->check;
    check += (__u32)bpf_htons(0x0100);
    ip->check = (__sum16)(check + (check >= 0xFFFF));
    ip->ttl--;
}

// Set by the loader. While 0 the verifier prunes the route cache.
volatile const __u32 scrub_route_cache = 0;

// Successful FIB results per destination, reused until the current time window
// (2^ROUTE_CACHE_TIME_SHIFT ns) ends.
// Everything that changes an answer must be in the key or cached with it. The
// exceptions are listed for -scrub-route-cache in docs/operations.md.
#define ROUTE_CACHE_BITS       10
#define ROUTE_CACHE_SLOTS      (1 << ROUTE_CACHE_BITS)
#define ROUTE_CACHE_TIME_SHIFT 26   // 67 ms

struct route_cache_entry {
    __u32 dst[4];           // IPv4 uses word 0 only
    __u32 window;
    __u32 in_ifindex;
    __u32 ifindex;
    __u16 mtu;
    __u8  tos;
    __u8  family;           // 0: unused
    __u8  dmac[ETH_ALEN];
    __u8  smac[ETH_ALEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, ROUTE_CACHE_SLOTS);
    __type(key, __u32);
    __type(value, struct route_cache_entry);
} route_cache SEC(".maps");

// bpf_fib_lookup, or its cached result. fib must be zeroed before it is filled
// in, so that the unused address words are 0 for IPv4.
static __always_inline int scrub_fib_lookup(struct xdp_md *ctx, struct bpf_fib_lookup *fib, __u8 tos, __u64 now) {
    if (!scrub_route_cache)
        return bpf_fib_lookup(ctx, fib, sizeof(*fib), 0);

    __u32 window = now >> ROUTE_CACHE_TIME_SHIFT;
    __u64 h = hash_v6(scrub_hash_keys[0], 1, (struct in6_addr *)fib->ipv6_dst);
    __u32 idx = h >> (64 - ROUTE_CACHE_BITS);
    struct route_cache_entry *e = bpf_map_lookup_elem(&route_cache, &idx);
    if (e && e->window == window && e->family == fib->family && e->tos == tos &&
        e->in_ifindex == ctx->ingress_ifindex && fib->tot_len && fib->tot_len <= e->mtu &&
        e->dst[0] == fib->ipv6_dst[0] && e->dst[1] == fib->ipv6_dst[1] &&
        e->dst[2] == fib->ipv6_dst[2] && e->dst[3] == fib->ipv6_dst[3]) {
        fib->ifindex = e->ifindex;
        __builtin_memcpy(fib->dmac, e->dmac, ETH_ALEN);
        __builtin_memcpy(fib->smac, e->smac, ETH_ALEN);
        return BPF_FIB_LKUP_RET_SUCCESS;
    }

    // tot_len 0 skips the helper's MTU check, so it returns no MTU.
    if (!e || !fib->tot_len)
        return bpf_fib_lookup(ctx, fib, sizeof(*fib), 0);
    // The helper overwrites the destination, and possibly the family, with the
    // next hop's, and tot_len with the MTU.
    __u8 family = fib->family;
    e->family = 0;
    __builtin_memcpy(e->dst, fib->ipv6_dst, sizeof(e->dst));
    int rc = bpf_fib_lookup(ctx, fib, sizeof(*fib), 0);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS)
        return rc;
    e->window = window;
    e->in_ifindex = ctx->ingress_ifindex;
    e->ifindex = fib->ifindex;
    e->mtu = fib->mtu_result;
    e->tos = tos;
    __builtin_memcpy(e->dmac, fib->dmac, ETH_ALEN);
    __builtin_memcpy(e->smac, fib->smac, ETH_ALEN);
    e->family = family;
    return rc;
}

static __always_inline int scrub_forward_v4(struct xdp_md *ctx, struct ethhdr *eth, struct iphdr *ip,
                                            int tagged, int is_monitor, struct scrub_hs *hs, __u64 now) {
    // Options such as source routing or router alert need the kernel, which
    // applies its own policy (accept_source_route) to them. Before the VLAN
    // check, which is exempt from the slow-path limit.
    if (ip->ihl > 5)
        return scrub_slow_path(ctx, SCRUB_SLOW_IP_OPTIONS, SCRUB_FAMILY_V4, is_monitor);
    // Forwarding a tagged frame would carry the outside VLAN onto the inside;
    // the kernel's VLAN sub-interfaces handle it correctly.
    if (tagged)
        return scrub_slow_path(ctx, SCRUB_SLOW_VLAN, SCRUB_FAMILY_V4, is_monitor);
    if (ip->ttl <= 1)
        return scrub_slow_path(ctx, SCRUB_SLOW_TTL, SCRUB_FAMILY_V4, is_monitor);

    struct bpf_fib_lookup fib = {};
    fib.family = AF_INET;
    fib.tos = ip->tos;
    fib.l4_protocol = ip->protocol;
    fib.tot_len = bpf_ntohs(ip->tot_len);
    fib.ipv4_src = ip->saddr;
    fib.ipv4_dst = ip->daddr;
    fib.ifindex = ctx->ingress_ifindex;

    int rc = scrub_fib_lookup(ctx, &fib, ip->tos, now);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS)
        return scrub_fib_slow_path(ctx, rc, SCRUB_FAMILY_V4, is_monitor);
    // XDP_PASS on a miss, so a route out of any other port is checked before
    // the frame is rewritten, with one devmap lookup instead of two.
    if (bpf_redirect_map(&tx_ports, fib.ifindex, XDP_PASS) != XDP_REDIRECT)
        return scrub_slow_path(ctx, SCRUB_SLOW_EGRESS_OTHER, SCRUB_FAMILY_V4, is_monitor);

    ip_decrease_ttl(ip);
    return scrub_redirect(ctx, eth, &fib, SCRUB_FAMILY_V4, hs);
}

static __always_inline int scrub_forward_v6(struct xdp_md *ctx, struct ethhdr *eth, struct ipv6hdr *ip6,
                                            int tagged, int is_monitor, struct scrub_hs *hs, __u64 now) {
    if (tagged)
        return scrub_slow_path(ctx, SCRUB_SLOW_VLAN, SCRUB_FAMILY_V6, is_monitor);
    if (ip6->hop_limit <= 1)
        return scrub_slow_path(ctx, SCRUB_SLOW_TTL, SCRUB_FAMILY_V6, is_monitor);

    struct bpf_fib_lookup fib = {};
    fib.family = AF_INET6;
    fib.flowinfo = *(__be32 *)ip6 & bpf_htonl(0x0FFFFFFF);
    fib.l4_protocol = ip6->nexthdr;
    fib.tot_len = bpf_ntohs(ip6->payload_len) + sizeof(struct ipv6hdr);
    __builtin_memcpy(fib.ipv6_src, &ip6->saddr, 16);
    __builtin_memcpy(fib.ipv6_dst, &ip6->daddr, 16);
    fib.ifindex = ctx->ingress_ifindex;

    __u8 tos = bpf_ntohl(fib.flowinfo) >> 20;
    int rc = scrub_fib_lookup(ctx, &fib, tos, now);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS)
        return scrub_fib_slow_path(ctx, rc, SCRUB_FAMILY_V6, is_monitor);
    // XDP_PASS on a miss, so a route out of any other port is checked before
    // the frame is rewritten, with one devmap lookup instead of two.
    if (bpf_redirect_map(&tx_ports, fib.ifindex, XDP_PASS) != XDP_REDIRECT)
        return scrub_slow_path(ctx, SCRUB_SLOW_EGRESS_OTHER, SCRUB_FAMILY_V6, is_monitor);

    ip6->hop_limit--;
    return scrub_redirect(ctx, eth, &fib, SCRUB_FAMILY_V6, hs);
}

// Link-scoped and multicast traffic (routing protocols, neighbour discovery)
// must always reach the kernel, and is never forwarded anyway.
static __always_inline int scrub_link_scope_v4(__u32 daddr) {
    return (daddr & bpf_htonl(0xF0000000)) == bpf_htonl(0xE0000000) || daddr == 0xFFFFFFFF;
}

static __always_inline int scrub_link_scope_v6(struct in6_addr *daddr) {
    __u8 b0 = daddr->in6_u.u6_addr8[0];
    __u8 b1 = daddr->in6_u.u6_addr8[1];
    return b0 == 0xFF || (b0 == 0xFE && (b1 & 0xC0) == 0x80);
}

// Sources no real packet from another host can have. The kernel refuses them
// when it routes or receives a packet, but a redirected packet never gets
// there. 240.0.0.0/4 is not listed because the kernel accepts it as unicast.
static __always_inline int scrub_bogus_src_v4(__u32 saddr, __u32 daddr) {
    __u32 net = saddr & bpf_htonl(0xFF000000);
    return net == 0 || net == bpf_htonl(0x7F000000) ||      // 0/8, 127/8
           (saddr & bpf_htonl(0xF0000000)) == bpf_htonl(0xE0000000) || // 224/4
           saddr == 0xFFFFFFFF || saddr == daddr;
}

static __always_inline int scrub_bogus_src_v6(struct in6_addr *saddr, struct in6_addr *daddr) {
    __u32 *s = saddr->in6_u.u6_addr32;
    __u32 *d = daddr->in6_u.u6_addr32;
    if ((s[0] & bpf_htonl(0xFF000000)) == bpf_htonl(0xFF000000)) // ff00::/8
        return 1;
    if (s[0] == 0 && s[1] == 0 &&
        (s[2] == bpf_htonl(0xFFFF) ||                          // ::ffff:0:0/96
         (s[2] == 0 && (s[3] == 0 || s[3] == bpf_htonl(1)))))  // ::, ::1
        return 1;
    return s[0] == d[0] && s[1] == d[1] && s[2] == d[2] && s[3] == d[3];
}

// Neighbour discovery (ICMPv6 133-137) may be unicast to a global address,
// e.g. NUD probes from the edge router. Hop limit 255 proves it was sent on
// this link (RFC 4861); anything else gets the checks other packets get.
static __always_inline int scrub_is_nd(struct ipv6hdr *ip6, void *data_end) {
    if (ip6->nexthdr != IPPROTO_ICMPV6 || ip6->hop_limit != 255)
        return 0;
    __u8 *type = (void *)(ip6 + 1);
    if ((void *)(type + 1) > data_end)
        return 0;
    return *type >= 133 && *type <= 137;
}

// --- Scrub runtime rules ---
//
// Rules arrive from userspace already flattened: each LPM entry (destination
// prefix) lists the slots of every rule whose dst_prefix covers it, sorted by
// priority, so the longest-prefix match alone yields the right candidates in
// order. The trie sits behind a one-slot map-in-map so each change swaps in
// atomically; rule bodies are never modified in place, so a reader holding
// the old trie still sees consistent rules. Layouts are mirrored in
// pkg/collector/ebpf/rules.go.
#define RULES_MAX       4096   // per family
#define RULE_SLOTS      16384  // both families, plus slots awaiting release
#define RULES_PER_DST   32
#define RULE_MAX_RANGES 8
#define RULE_MAX_SRCS   8

#define RULE_ACTION_DROP       1
#define RULE_ACTION_RATE_LIMIT 2
#define RULE_ACTION_PASS       3
// TCP packets of no connection the node knows; see "Scrub connections".
#define RULE_ACTION_DROP_UNESTABLISHED  4
#define RULE_ACTION_COUNT_UNESTABLISHED 5
#define RULE_ACTIONS                    8 // a power of two above the largest

#define RULE_FRAG_ANY  0
#define RULE_FRAG_ONLY 1
#define RULE_FRAG_NONE 2

struct rule_range {
    __u16 from;
    __u16 to;
};

// Network byte order, address pre-masked; IPv4 uses word 0 only.
struct rule_prefix {
    __u32 addr[4];
    __u32 mask[4];
};

struct scrub_rule {
    __u64 proto_bits[4];
    __u64 rate_window_ns;
    __u64 rate_budget;      // packets allowed per window
    struct rule_prefix srcs[RULE_MAX_SRCS];
    struct rule_range sports[RULE_MAX_RANGES];
    struct rule_range dports[RULE_MAX_RANGES];
    __u16 len_from;
    __u16 len_to;           // 0: any length
    __u8  action;
    __u8  any_proto;
    __u8  n_srcs;
    __u8  n_sports;
    __u8  n_dports;
    __u8  fragment;
    __u8  tcp_flags_mask;
    __u8  tcp_flags_value;
    // IPv4 only: srcs are sorted, src_lo/src_hi (host byte order) span them,
    // and src_bsearch says they all share one prefix length. Userspace also
    // sorts and merges the port ranges, so both can be binary-searched.
    __u8  src_bsearch;
    __u8  pad[3];
    __u32 src_lo;
    __u32 src_hi;
};

// The part of a rule that rejects most packets, kept next to the slot so a
// miss does not touch the rule body. It may only reject packets the body
// would reject too: port bounds span all of the rule's ranges, and anything
// it cannot express is left open (proto_any, 0-65535, 0-0xFFFFFFFF).
struct rule_summary {
    __u32 src_lo;           // IPv4 only, host byte order, as in scrub_rule
    __u32 src_hi;
    __u16 sport_lo;
    __u16 sport_hi;
    __u16 dport_lo;
    __u16 dport_hi;
    __u8  proto;
    __u8  proto_any;        // any protocol, or more than one
    __u8  pad[2];
};

// Options that TUNE rules set for a destination, resolved by userspace. In every
// field 0 leaves the collector's own value in force.
struct rule_tune {
    __u16 hs_gate;          // scrub_hs_gate + 1
    __u8  fp_sample;        // low half: forwarded, high half: dropped packets;
                            // each n + 1 to count one in 2^n
    __u8  sc_mode;          // SYN cookie mode + 1
};

#define RULE_CONNS_ANY  1 // a listed rule is an UNESTABLISHED one
#define RULE_CONNS_DROP 2 // one of them drops

struct rule_list {
    __u16 count;            // may be 0: only TUNE rules
    __u8  has_pass;         // a listed rule has RULE_ACTION_PASS
    __u8  conns;            // RULE_CONNS_* bits
    struct rule_tune tune;
    __u16 slots[RULES_PER_DST];
    struct rule_summary summary[RULES_PER_DST];
};

struct rule_bucket {
    __u64 window;
    __u64 count;
    __u64 pad[6];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, RULE_SLOTS);
    __type(key, __u32);
    __type(value, struct scrub_rule);
} scrub_rules SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, RULE_SLOTS);
    __type(key, __u32);
    __type(value, struct rule_bucket);
} rule_buckets SEC(".maps");

// What one rule matched, and how much of that it dropped (nothing in monitor
// mode). Bytes are IP lengths, as in the fingerprints.
struct rule_counter {
    __u64 packets;
    __u64 bytes;
    __u64 dropped_packets;
    __u64 dropped_bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, RULE_SLOTS);
    __type(key, __u32);
    __type(value, struct rule_counter);
} rule_counters SEC(".maps");

// Rules for single addresses. An address found here needs no trie lookup: its
// list already includes the rules of every wider prefix around it.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct {
        __uint(type, BPF_MAP_TYPE_HASH);
        __uint(max_entries, RULES_MAX);
        __uint(map_flags, BPF_F_NO_PREALLOC);
        __uint(key_size, sizeof(__u32));
        __uint(value_size, sizeof(struct rule_list));
    });
} rule_hosts_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct {
        __uint(type, BPF_MAP_TYPE_HASH);
        __uint(max_entries, RULES_MAX);
        __uint(map_flags, BPF_F_NO_PREALLOC);
        __uint(key_size, sizeof(struct in6_addr));
        __uint(value_size, sizeof(struct rule_list));
    });
} rule_hosts_v6 SEC(".maps");

// Rules for wider prefixes.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct {
        __uint(type, BPF_MAP_TYPE_LPM_TRIE);
        __uint(max_entries, RULES_MAX);
        __uint(map_flags, BPF_F_NO_PREALLOC);
        // Sizes rather than types: BTF would only carry rule_list as a
        // forward declaration, which loaders cannot size.
        __uint(key_size, sizeof(struct lpm_key_v4));
        __uint(value_size, sizeof(struct rule_list));
    });
} rules_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct {
        __uint(type, BPF_MAP_TYPE_LPM_TRIE);
        __uint(max_entries, RULES_MAX);
        __uint(map_flags, BPF_F_NO_PREALLOC);
        // Sizes rather than types: BTF would only carry rule_list as a
        // forward declaration, which loaders cannot size.
        __uint(key_size, sizeof(struct lpm_key_v6));
        __uint(value_size, sizeof(struct rule_list));
    });
} rules_v6 SEC(".maps");

struct rule_pkt {
    // src to dport are laid out like struct tcp_session_key_v6; ports are in
    // host byte order.
    __u32 src[4];
    __u32 dst[4];
    __u16 sport;
    __u16 dport;
    __u16 len;
    __u8  proto;
    __u8  has_ports;
    __u8  has_tcp       : 1;
    __u8  conn_sampled  : 1; // judged for scrub_conn_sample_mask + 1 packets
    __u8  conn_skipped  : 1; // one of the others: not judged, not fingerprinted
    __u8  tcp_flags;
    __u8  v6;
    // Packed, because the IPv6 path has no stack left to grow into.
    __u8  is_frag       : 1;
    __u8  allowlisted   : 1;
    __u8  hidden        : 3; // RULE_HIDDEN_* bits
    __u8  ttl_bucket    : 3; // TTL or hop limit / 32
    __u8  blocked       : 1; // dropped unless a PASS rule matches
    __u8  sc_mode       : 2; // rule_tune.sc_mode
    __u8  conn          : 2; // CONN_*, set by the first rule that asks
    __u8  unestablished : 1; // a DROP_ or COUNT_UNESTABLISHED rule matched
    __u8  learn         : 1; // an opening SYN to a destination with such a rule
    __u8  simple        : 1; // for TCP: as for scrub_syncookie
    __u8  fp_sample;         // rule_tune.fp_sample
    __u16 hs_gate;           // rule_tune.hs_gate
};

// Header fields that XDP cannot read but the receiver may. Set only for
// allowlisted sources: other senders' packets like this are dropped as
// malformed, or rate limited as UDP, after the rules. A DROP rule treats a
// condition on a hidden field as met, as do the UNESTABLISHED ones, and other rules as failed, so hiding the
// field does not get a packet past a DROP rule.
#define RULE_HIDDEN_L4    1 // ports and TCP flags
#define RULE_HIDDEN_PROTO 2
#define RULE_HIDDEN_FRAG  4 // whether it is a fragment

static __always_inline void rule_pkt_ports(struct rule_pkt *p, __u8 proto, void *l4, void *data_end) {
    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return;
        p->sport = bpf_ntohs(tcp->source);
        p->dport = bpf_ntohs(tcp->dest);
        p->has_ports = 1;
        p->has_tcp = 1;
        p->tcp_flags = tcp_flags_raw(tcp);
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            return;
        p->sport = bpf_ntohs(udp->source);
        p->dport = bpf_ntohs(udp->dest);
        p->has_ports = 1;
    }
}

// Shorter frames are padded, so up to this many bytes from the IP header on may
// be padding. With a VLAN tag it can be 4 bytes less, never more.
#define ETH_MIN_PAYLOAD 46

// The sender chooses the declared length, so the frame's counts when it is
// larger: otherwise a flood of large frames passes a rule on packet length by
// declaring a small one. A frame shorter than declared keeps the declared
// length, since data_end only covers the first buffer of a multi-buffer frame.
static __always_inline __u16 rule_pkt_len(void *l3, void *data_end, __u32 declared) {
    __u32 len = data_end - l3;
    return len > declared && len > ETH_MIN_PAYLOAD ? len : declared;
}

static __always_inline void rule_pkt_v4(struct rule_pkt *p, struct iphdr *ip, void *data_end) {
    p->src[0] = ip->saddr;
    p->dst[0] = ip->daddr;
    p->len = rule_pkt_len(ip, data_end, bpf_ntohs(ip->tot_len));
    p->proto = ip->protocol;
    p->is_frag = (ip->frag_off & bpf_htons(IP_MF | IP_OFFSET)) != 0;
    // Later fragments carry payload where the L4 header would be, and tiny
    // ones only part of it.
    if (ipv4_tiny_tcp_frag(ip)) {
        if (p->allowlisted)
            p->hidden = RULE_HIDDEN_L4;
        return;
    }
    if (ip->frag_off & bpf_htons(IP_OFFSET))
        return;
    __u32 ihl = ip->ihl;
    if (ihl < 5 || ihl > 15)
        return;
    p->simple = ihl == 5 && !p->is_frag;
    rule_pkt_ports(p, ip->protocol, (void *)ip + ihl * 4, data_end);
}

static __always_inline void rule_pkt_v6(struct rule_pkt *p, struct ipv6hdr *ip6, __u8 l4_proto,
                                        void *l4_hdr, int is_frag, void *data_end) {
    __builtin_memcpy(p->src, &ip6->saddr, 16);
    __builtin_memcpy(p->dst, &ip6->daddr, 16);
    p->v6 = 1;
    p->len = rule_pkt_len(ip6, data_end, bpf_ntohs(ip6->payload_len) + sizeof(struct ipv6hdr));
    p->proto = l4_proto;
    p->is_frag = is_frag;
    if (l4_proto == IP6_EXT_FRAGMENT) {
        // Later fragment: no L4 header, so no ports or flags.
        struct ip6_frag_hdr *fh = l4_hdr;
        if ((void *)(fh + 1) > data_end)
            return;
        p->proto = fh->nexthdr;
        // The two cases check_l4_v6 does not take at face value either.
        if (!p->allowlisted)
            return;
        if (p->proto == IPPROTO_TCP && (bpf_ntohs(fh->frag_off) & IP6_FRAG_OFFSET) < sizeof(struct tcphdr))
            p->hidden = RULE_HIDDEN_L4;
        else if (p->proto == IP6_EXT_HOPOPTS || p->proto == IP6_EXT_ROUTING || p->proto == IP6_EXT_DSTOPTS)
            p->hidden = RULE_HIDDEN_PROTO;
        return;
    }
    p->simple = l4_hdr == (void *)(ip6 + 1);
    rule_pkt_ports(p, l4_proto, l4_hdr, data_end);
}

// Rule matching runs for every rule covering a destination on every packet,
// so the per-rule loops are binary searches over data userspace sorted.
static __always_inline int rule_range_match(struct rule_range *ranges, __u8 n, __u16 v) {
    if (n == 0)
        return 1;
    __u32 lo = 0, hi = n;
    #pragma unroll
    for (int i = 0; i < 3; i++) {
        if (lo + 1 >= hi)
            break;
        __u32 mid = (lo + hi) / 2;
        if (ranges[mid & (RULE_MAX_RANGES - 1)].from <= v)
            lo = mid;
        else
            hi = mid;
    }
    struct rule_range *r = &ranges[lo & (RULE_MAX_RANGES - 1)];
    return v >= r->from && v <= r->to;
}

static __always_inline int rule_src_match_v4(struct scrub_rule *r, struct rule_pkt *p) {
    __u32 src = bpf_ntohl(p->src[0]);
    if (src < r->src_lo || src > r->src_hi)
        return 0;
    if (r->src_bsearch) {
        __u32 masked = src & bpf_ntohl(r->srcs[0].mask[0]);
        __u32 lo = 0, hi = r->n_srcs;
        #pragma unroll
        for (int i = 0; i < 4; i++) {
            if (lo >= hi)
                break;
            __u32 mid = (lo + hi) / 2;
            __u32 addr = bpf_ntohl(r->srcs[mid & (RULE_MAX_SRCS - 1)].addr[0]);
            if (addr == masked)
                return 1;
            if (addr < masked)
                lo = mid + 1;
            else
                hi = mid;
        }
        return 0;
    }
    for (int i = 0; i < RULE_MAX_SRCS; i++) {
        if (i >= r->n_srcs)
            break;
        struct rule_prefix *pf = &r->srcs[i];
        if ((p->src[0] & pf->mask[0]) == pf->addr[0])
            return 1;
    }
    return 0;
}

static __always_inline int rule_src_match(struct scrub_rule *r, struct rule_pkt *p) {
    if (r->n_srcs == 0)
        return 1;
    if (!p->v6)
        return rule_src_match_v4(r, p);
    for (int i = 0; i < RULE_MAX_SRCS; i++) {
        if (i >= r->n_srcs)
            break;
        struct rule_prefix *pf = &r->srcs[i];
        if ((p->src[0] & pf->mask[0]) == pf->addr[0] &&
            (p->src[1] & pf->mask[1]) == pf->addr[1] &&
            (p->src[2] & pf->mask[2]) == pf->addr[2] &&
            (p->src[3] & pf->mask[3]) == pf->addr[3])
            return 1;
    }
    return 0;
}

static __always_inline int rule_match(struct scrub_rule *r, struct rule_pkt *p) {
    __u8 hidden = p->hidden;
    // DROP and the UNESTABLISHED actions; PASS and RATE_LIMIT lie between.
    if (hidden && (r->action == RULE_ACTION_RATE_LIMIT || r->action == RULE_ACTION_PASS)) {
        if ((!r->any_proto && (hidden & RULE_HIDDEN_PROTO)) || (r->fragment && (hidden & RULE_HIDDEN_FRAG)))
            return 0;
        hidden = 0; // ports and flags fail below, being unset
    }
    if (!r->any_proto && !(hidden & RULE_HIDDEN_PROTO) && !(r->proto_bits[(p->proto >> 6) & 3] & (1ULL << (p->proto & 63))))
        return 0;
    if (r->fragment == RULE_FRAG_ONLY && !p->is_frag && !(hidden & RULE_HIDDEN_FRAG))
        return 0;
    if (r->fragment == RULE_FRAG_NONE && p->is_frag)
        return 0;
    if (r->len_to && (p->len < r->len_from || p->len > r->len_to))
        return 0;
    if (hidden & RULE_HIDDEN_L4)
        goto src; // a shared call keeps the verifier's work down
    if (r->tcp_flags_mask && (!p->has_tcp || (p->tcp_flags & r->tcp_flags_mask) != r->tcp_flags_value))
        return 0;
    // A port condition cannot hold for packets without ports (other
    // protocols, later fragments).
    if ((r->n_sports || r->n_dports) && !p->has_ports)
        return 0;
    if (!rule_range_match(r->sports, r->n_sports, p->sport) ||
        !rule_range_match(r->dports, r->n_dports, p->dport))
        return 0;
src:
    return rule_src_match(r, p);
}

// One bucket per rule shared by all CPUs, so a flow hashed to a single RX
// queue still gets the full rate. Two CPUs may both reset a new window; that
// admits at most a few extra packets. Windows only move forward, so a CPU
// with a slightly older timestamp cannot reopen a finished window.
static __always_inline int rule_over_rate(__u32 slot, struct scrub_rule *r, __u64 now) {
    struct rule_bucket *b = bpf_map_lookup_elem(&rule_buckets, &slot);
    if (!b || !r->rate_window_ns)
        return 0;
    __u64 window = now / r->rate_window_ns;
    if (window > b->window) {
        b->window = window;
        b->count = 0;
    }
    if (b->count >= r->rate_budget)
        return 1;
    return __sync_fetch_and_add(&b->count, 1) >= r->rate_budget;
}

// --- Scrub connections ---
//
// Lets a rule drop the TCP packets that belong to no connection (ACK, FIN, RST
// and SYN-ACK floods). Replies bypass the node and a diversion starts in the
// middle of connections, so the node cannot follow handshakes. A connection
// counts as known once two packets with the same addresses and ports carried
// nearby sequence numbers: SYN and ACK of a new connection, or a packet and
// its retransmission of one that was open before. Random floods never repeat
// a packet that way.
//
// Two tables, so a flood cannot evict real connections: scrub_seen remembers
// single packets in a fixed array that a flood merely overwrites, without
// locks or allocation, and only the second packet inserts into the LRU.
// Layouts are mirrored in pkg/collector/ebpf/connections.go.

// Set by the loader. scrub_seen_mask is the number of scrub_seen buckets
// minus one, 0 while connections are not tracked; scrub_seen_seed is random,
// so an attacker cannot aim at one bucket.
volatile const __u32 scrub_seen_mask = 0;
volatile const __u64 scrub_seen_seed = 0;
// Set by the loader: 2^n - 1 to judge one in 2^n packets where the rules only
// count packets of no connection, 0 (the default) for all.
volatile const __u32 scrub_conn_sample_mask = 0;

#define CONN_UNKNOWN       0
#define CONN_ESTABLISHED   1 // or a SYN, which is never judged
#define CONN_UNESTABLISHED 2
#define CONN_COOKIE_RST    3 // only the SYN cookie check can tell

#define CONN_EV_KNOWN         0
#define CONN_EV_ADMITTED      1
#define CONN_EV_UNESTABLISHED 2
#define CONN_EVENTS           3

#define CONN_FIN 0x01
#define CONN_SYN 0x02
#define CONN_RST 0x04
#define CONN_ACK 0x10

// One seen packet in 64 bits, so a CPU always reads a consistent one:
//   63..52 time, in ticks of 2^27 ns (134 ms)
//   51..40 sequence number >> 20 (of the packet after a SYN)
//   39..28 acknowledgment number >> 20
//   27     the packet was a SYN: there is no acknowledgment number to compare
//   26..0  hash of addresses and ports; the bucket holds further bits
#define SEEN_CELLS      8           // one cache line
#define SEEN_TICK_SHIFT 27
#define SEEN_MAX_AGE    480         // ticks, about 64 s: the longest TCP backoff
#define SEEN_SYN        (1ULL << 27)
#define SEEN_TAG_MASK   0x7FFFFFFULL
#define SEEN_NEAR       16          // MiB either way; near by chance: 1 in 124, both numbers 1 in 15000

struct seen_bucket {
    __u64 cells[SEEN_CELLS];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1); // sized by the loader
    __type(key, __u32);
    __type(value, struct seen_bucket);
} scrub_seen SEC(".maps");

// Ports are in host byte order. Value: when the connection was admitted
// (bpf_ktime_get_ns).
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1); // sized by the loader
    __type(key, struct tcp_session_key);
    __type(value, __u64);
} scrub_conns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1); // sized by the loader
    __type(key, struct tcp_session_key_v6);
    __type(value, __u64);
} scrub_conns_v6 SEC(".maps");

// Key for scrub_conns_v6: too large for the stack that nested calls share, and
// before Linux 6.2 the verifier refuses a key in the caller's memory.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tcp_session_key_v6);
} scrub_conn_key SEC(".maps");

// Indexed family * CONN_EVENTS + event.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2 * CONN_EVENTS);
    __type(key, __u32);
    __type(value, __u64);
} scrub_conn_stats SEC(".maps");

static __always_inline __u32 conn_weight(struct rule_pkt *p) {
    return p->conn_sampled ? scrub_conn_sample_mask + 1 : 1;
}

static __always_inline void conn_count(struct rule_pkt *p, __u32 ev) {
    __u32 idx = (p->v6 ? CONN_EVENTS : 0) + ev;
    __u64 *c = bpf_map_lookup_elem(&scrub_conn_stats, &idx);
    // Each connection is admitted once, so that is not scaled up.
    if (c)
        *c += ev == CONN_EV_ADMITTED ? 1 : conn_weight(p);
}

static __always_inline __u64 conn_mix(__u64 h, __u64 v) {
    h = (h ^ v) * 0x9E3779B97F4A7C15ULL;
    return h ^ (h >> 32);
}

static __always_inline __u64 conn_hash(struct rule_pkt *p) {
    __u64 h = conn_mix(scrub_seen_seed, ((__u64)p->src[0] << 32) | p->dst[0]);
    if (p->v6) {
        h = conn_mix(h, ((__u64)p->src[1] << 32) | p->dst[1]);
        h = conn_mix(h, ((__u64)p->src[2] << 32) | p->dst[2]);
        h = conn_mix(h, ((__u64)p->src[3] << 32) | p->dst[3]);
    }
    h = conn_mix(h, ((__u32)p->sport << 16) | p->dport);
    return conn_mix(h, scrub_seen_seed);
}

static __always_inline int conn_opening_syn(__u8 flags) {
    return (flags & (CONN_SYN | CONN_ACK | CONN_RST | CONN_FIN)) == CONN_SYN;
}

static __always_inline int seen_near(__u32 a, __u32 b) {
    return ((a - b + SEEN_NEAR) & 0xFFF) <= 2 * SEEN_NEAR;
}

static __always_inline int conn_lookup(struct rule_pkt *p, __u64 now, int admit) {
    if (p->v6) {
        __u32 zero = 0;
        struct tcp_session_key_v6 *k6 = bpf_map_lookup_elem(&scrub_conn_key, &zero);
        if (!k6)
            return 0;
        __builtin_memcpy(k6, p->src, sizeof(*k6));
        if (admit)
            return bpf_map_update_elem(&scrub_conns_v6, k6, &now, BPF_ANY) == 0;
        return bpf_map_lookup_elem(&scrub_conns_v6, k6) != NULL;
    }
    struct tcp_session_key k = {};
    k.saddr = p->src[0];
    k.daddr = p->dst[0];
    k.sport = p->sport;
    k.dport = p->dport;
    if (admit)
        return bpf_map_update_elem(&scrub_conns, &k, &now, BPF_ANY) == 0;
    return bpf_map_lookup_elem(&scrub_conns, &k) != NULL;
}

// Whether scrub_syncookie will take a RST for the answer to a challenge;
// defined with the SYN cookies below.
static __always_inline int sc_awaits_rst(struct rule_pkt *p, __u64 now);

// Returns CONN_ESTABLISHED, CONN_UNESTABLISHED or CONN_COOKIE_RST, and
// remembers the packet.
// Call once per packet: a second call would take the packet for its own
// retransmission. Global so the verifier checks it once.
__attribute__((noinline)) int scrub_conn_state(struct rule_pkt *p, __u32 seq, __u32 ack_seq) {
    if (!p)
        return CONN_ESTABLISHED;
    __u32 mask = scrub_seen_mask;
    if (!mask)
        return CONN_ESTABLISHED;
    // As for a DROP rule, hiding the TCP header does not help.
    if (p->hidden) {
        conn_count(p, CONN_EV_UNESTABLISHED);
        return CONN_UNESTABLISHED;
    }
    if (!p->has_tcp)
        return CONN_ESTABLISHED;

    __u8 flags = p->tcp_flags;
    int syn = conn_opening_syn(flags);
    __u64 now = bpf_ktime_get_ns();
    if (!syn && conn_lookup(p, now, 0)) {
        conn_count(p, CONN_EV_KNOWN);
        return CONN_ESTABLISHED;
    }

    __u64 h = conn_hash(p);
    __u32 idx = (__u32)h & mask;
    struct seen_bucket *b = bpf_map_lookup_elem(&scrub_seen, &idx);
    if (!b)
        return CONN_ESTABLISHED;
    __u64 tag = (h >> 32) & SEEN_TAG_MASK;
    __u32 tick = (now >> SEEN_TICK_SHIFT) & 0xFFF;

    __u32 slot = 0, oldest = 0;
    __u64 seen = 0;
    for (__u32 i = 0; i < SEEN_CELLS; i++) {
        __u64 c = b->cells[i];
        __u32 age = c ? (tick - (__u32)(c >> 52)) & 0xFFF : 0x1000;
        // Another CPU can be a tick ahead.
        if (age == 0xFFF)
            age = 0;
        if ((c & SEEN_TAG_MASK) == tag && age < SEEN_MAX_AGE) {
            seen = c;
            slot = i;
            break;
        }
        if (age >= oldest) {
            oldest = age;
            slot = i;
        }
    }

    if (!syn && seen) {
        // A RST after a SYN can answer an out-of-sequence SYN cookie. Its
        // numbers are the cookie's, so they are not compared here: the cookie
        // check judges it. Without a challenge it is like any other RST.
        // Testing the flag here too saves 32 bytes of stack on old kernels.
        if ((flags & CONN_RST) && (seen & SEEN_SYN) && sc_awaits_rst(p, now))
            return CONN_COOKIE_RST;
        if (!(flags & CONN_RST) && seen_near(seq >> 20, (__u32)(seen >> 40)) &&
            ((seen & SEEN_SYN) || seen_near(ack_seq >> 20, (__u32)(seen >> 28)))) {
            conn_lookup(p, now, 1);
            conn_count(p, CONN_EV_ADMITTED);
            return CONN_ESTABLISHED;
        }
    }
    // A RST never opens a connection and is not retransmitted.
    if (!(flags & CONN_RST)) {
        __u64 c = ((__u64)tick << 52) | tag;
        if (syn)
            c |= ((__u64)((seq + 1) >> 20) << 40) | SEEN_SYN;
        else
            c |= ((__u64)(seq >> 20) << 40) | ((__u64)(ack_seq >> 20) << 28);
        b->cells[slot & (SEEN_CELLS - 1)] = c;
    }
    if (syn)
        return CONN_ESTABLISHED;
    conn_count(p, CONN_EV_UNESTABLISHED);
    return CONN_UNESTABLISHED;
}

static __always_inline void rule_count(__u32 slot, __u32 len, __u32 weight, int dropped) {
    struct rule_counter *c = bpf_map_lookup_elem(&rule_counters, &slot);
    if (!c)
        return;
    c->packets += weight;
    c->bytes += (__u64)len * weight;
    if (dropped) {
        c->dropped_packets += weight;
        c->dropped_bytes += (__u64)len * weight;
    }
}

static __always_inline int rule_summary_match(struct rule_summary *s, struct rule_pkt *p, __u32 src) {
    // Hidden fields are resolved by rule_match; the summary must not reject a
    // DROP rule before that logic sees them.
    if (!p->hidden) {
        if (!s->proto_any && s->proto != p->proto)
            return 0;
        // Packets without ports have both set to 0; a rule with port conditions
        // that lets them through here rejects them in rule_match.
        if (p->dport < s->dport_lo || p->dport > s->dport_hi ||
            p->sport < s->sport_lo || p->sport > s->sport_hi)
            return 0;
    }
    return src >= s->src_lo && src <= s->src_hi;
}

// With more rules than this for a destination, the source is looked up before
// the walk, so a blocked source skips it. With fewer, the walk costs less than
// a miss in the large block table, which every packet caught by a DROP rule
// would pay for nothing.
#define RULES_BEFORE_SRC 4

static __noinline struct rule_list *scrub_rule_list(struct rule_pkt *p) {
    struct rule_list *list;
    void *table;
    __u32 set = CONFIG_KEY_SCRUB_RULES;
    __u32 *word = bpf_map_lookup_elem(&config_map, &set);
    __u32 flags = word ? *word : 0;
    if (p->v6) {
        set = (flags >> SCRUB_RULES_SET_SHIFT_V6) & 1;
        if (!(flags & SCRUB_RULES_NO_HOSTS_V6)) {
            table = bpf_map_lookup_elem(&rule_hosts_v6, &set);
            list = table ? bpf_map_lookup_elem(table, p->dst) : NULL;
            if (list)
                return list;
        }
        if (flags & SCRUB_RULES_NO_PREFIXES_V6)
            return NULL;
        table = bpf_map_lookup_elem(&rules_v6, &set);
        if (!table)
            return NULL;
        struct lpm_key_v6 key;
        key.prefixlen = 128;
        __builtin_memcpy(key.data, p->dst, 16);
        return bpf_map_lookup_elem(table, &key);
    }
    set = (flags >> SCRUB_RULES_SET_SHIFT_V4) & 1;
    if (!(flags & SCRUB_RULES_NO_HOSTS_V4)) {
        table = bpf_map_lookup_elem(&rule_hosts_v4, &set);
        list = table ? bpf_map_lookup_elem(table, p->dst) : NULL;
        if (list)
            return list;
    }
    if (flags & SCRUB_RULES_NO_PREFIXES_V4)
        return NULL;
    table = bpf_map_lookup_elem(&rules_v4, &set);
    if (!table)
        return NULL;
    struct lpm_key_v4 key = { .prefixlen = 32, .data = p->dst[0] };
    return bpf_map_lookup_elem(table, &key);
}

// Returns ((slot + 1) << 3) | action for the first matching rule, or 0. An
// UNESTABLISHED rule is also returned while p->conn is still unknown: the
// caller then finds it out and calls again. p->learn is set for every opening
// SYN to a destination with such a rule: also when an earlier rule decides about
// it, it must be remembered, or the connection's next packet would be dropped.
// Deliberately a global function: the verifier checks it once on its own,
// whereas inlined, the rule loop is re-explored for every state of xdp_scrub
// and exceeds the instruction limit.
__attribute__((noinline)) int scrub_match_rules(struct rule_pkt *p, struct rule_list *list) {
    if (!p || !list)
        return 0;
    if (p->blocked && !list->has_pass)
        return 0;

    if (list->conns && p->has_tcp && conn_opening_syn(p->tcp_flags))
        p->learn = 1;
    __u32 src = p->v6 ? 0 : bpf_ntohl(p->src[0]);
    for (int i = 0; i < RULES_PER_DST; i++) {
        if (i >= list->count)
            break;
        if (!rule_summary_match(&list->summary[i], p, src))
            continue;
        __u32 slot = list->slots[i];
        struct scrub_rule *r = bpf_map_lookup_elem(&scrub_rules, &slot);
        if (!r || !rule_match(r, p))
            continue;
        __u32 action = r->action & (RULE_ACTIONS - 1);
        if (action >= RULE_ACTION_DROP_UNESTABLISHED) {
            if (p->conn == CONN_UNKNOWN) {
                // While no rule drops, a wrong verdict costs nothing, so a part
                // of the packets is enough. Not for opening SYNs, which make the
                // next packet of a new connection known. Random, so that every connection gets its turn.
                if (scrub_conn_sample_mask && !(list->conns & RULE_CONNS_DROP) && !p->learn) {
                    if (bpf_get_prandom_u32() & scrub_conn_sample_mask) {
                        p->conn_skipped = 1;
                        p->conn = CONN_ESTABLISHED;
                        continue;
                    }
                    p->conn_sampled = 1;
                }
                return ((slot + 1) << 3) | action;
            }
            if (p->conn != CONN_UNESTABLISHED)
                continue;
            p->unestablished = 1;
            // Counting must not change what the rules after it do.
            if (action == RULE_ACTION_COUNT_UNESTABLISHED) {
                // STE100: #175 sampling scales this per-rule counter.
                rule_count(slot, p->len, conn_weight(p), 0);
                continue;
            }
        }
        return ((slot + 1) << 3) | action;
    }
    return 0;
}

// --- Scrub fingerprints ---
//
// Per-destination traffic shapes for a controller, counted at the filtering
// verdict. Two sets of maps so userspace can drain one while XDP fills the other
// without losing increments: it bumps the generation in config_map, waits for
// in-flight packets, then reads and clears the set XDP no longer selects.
// Layouts are mirrored in pkg/collector/ebpf/fingerprint.go.
#define FP_MAP_SIZE 65536
#define CONFIG_KEY_FINGERPRINT 6
#define FP_EEXIST 17
#define FP_E2BIG 7
#define FP_EBUSY 16

struct fp_key {
    __u32 dst[4];
    __u32 src_net[2];   // source /24 or /48, network byte order
    __u16 dport;
    __u8  proto;
    __u8  size_bucket;
    __u8  ttl_bucket;
    __u8  dropped;
    __u8  family;
    __u8  unestablished; // a rule found no connection; dropped says whether it enforced
};

// syns are the TCP SYNs without ACK among the packets. Not part of the key, so
// that they do not take buckets of their own. sample is the rate (one in N) that
// packets was scaled up by last; opening SYNs can have a lower one. Kept to 16 bytes: at 24, a flood that a rule
// drops costs about 5% more, since some counters span two cache lines. packets
// cannot wrap, see fp_add, and is never below syns; 2^32 packets of at most 65535
// bytes fit in 48 bits.
struct fp_counter {
    __u32 packets;
    __u32 syns;
    __u64 bytes  : 48;
    __u64 sample : 16;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, FP_MAP_SIZE);
    __type(key, struct fp_key);
    __type(value, struct fp_counter);
} fingerprints_a SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, FP_MAP_SIZE);
    __type(key, struct fp_key);
    __type(value, struct fp_counter);
} fingerprints_b SEC(".maps");

// With -fingerprint-exact-totals, what finds no room above goes into smaller maps
// with less detail, so that a flood from random senders costs detail, not packets:
// first without the source network, then, as random ports fill that map too, only
// per destination and verdict.
#define FP_REST_SIZE 16384
#define FP_LEVELS 3

#define FP_REST_MAP(name)                        \
    struct {                                     \
        __uint(type, BPF_MAP_TYPE_PERCPU_HASH);  \
        __uint(max_entries, FP_REST_SIZE);       \
        __type(key, struct fp_key);              \
        __type(value, struct fp_counter);        \
    } name SEC(".maps")

FP_REST_MAP(fingerprints_nosrc_a);
FP_REST_MAP(fingerprints_nosrc_b);
FP_REST_MAP(fingerprints_dst_a);
FP_REST_MAP(fingerprints_dst_b);

struct fp_overflow {
    __u64 packets;
    __u32 full_gen[FP_LEVELS]; // generation in which this CPU found each map full
    __u32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct fp_overflow);
} fingerprint_overflow SEC(".maps");

// Fails if the counter has no room, after 2^32 packets on one CPU and interval.
static __always_inline int fp_add(struct fp_counter *c, __u64 len, __u32 packets, __u32 syns) {
    __u32 sum = c->packets + packets;
    if (sum < packets)
        return 0;
    c->packets = sum;
    c->syns += syns;
    c->bytes += len;
    c->sample = packets;
    return 1;
}

// Opens a bucket for the packets. Returns 0 if they were not counted.
static __always_inline int fp_insert(void *map, struct fp_key *k, struct fp_overflow *o, int level, __u64 len,
                                     __u32 gen, __u32 packets, __u32 syns) {
    // A failing insert takes a bucket lock and scans every CPU's free list;
    // under a spoofed-source flood that would hit every packet, so stop trying
    // until the next generation.
    if (o->full_gen[level] == gen)
        return 0;
    struct fp_counter init = { .packets = packets, .bytes = len, .syns = syns, .sample = packets };
    long err = bpf_map_update_elem(map, k, &init, BPF_NOEXIST);
    if (err == 0)
        return 1;
    // NOEXIST rather than ANY: another CPU inserting the same key first must
    // not have its count overwritten.
    if (err == -FP_EEXIST) {
        struct fp_counter *c = bpf_map_lookup_elem(map, k);
        return c && fp_add(c, len, packets, syns);
    }
    // Only a lost bucket-lock trylock (-EBUSY) is cheap and worth
    // retrying next packet. A full map (-E2BIG) stays full, and an
    // rqspinlock timeout or deadlock (-ETIMEDOUT/-EDEADLK) means the
    // lock is contended enough that retrying per packet would spin
    // again, so stop inserting until the next generation.
    if (err != -FP_EBUSY)
        o->full_gen[level] = gen;
    return 0;
}

static __always_inline int fp_bump(void *map, struct fp_key *k, struct fp_overflow *o, int level, __u64 len,
                                   __u32 gen, __u32 packets, __u32 syns) {
    struct fp_counter *c = bpf_map_lookup_elem(map, k);
    if (c)
        return fp_add(c, len, packets, syns);
    return fp_insert(map, k, o, level, len, gen, packets, syns);
}

// Set by the loader. While 0, packets without a bucket only count as overflow, and
// the verifier prunes the rest.
volatile const __u32 scrub_fp_exact_totals = 0;

// Counts the packets once, with as much detail as there is room for. packets and
// len are already scaled up by the sampling rate, so packets is that rate.
static __always_inline void fp_count(void *full, void *nosrc, void *dst, struct fp_key *k, __u64 len, __u32 gen,
                                     __u32 packets, __u32 syns) {
    struct fp_counter *c = bpf_map_lookup_elem(full, k);
    if (c && fp_add(c, len, packets, syns))
        return;
    __u32 zero = 0;
    struct fp_overflow *o = bpf_map_lookup_elem(&fingerprint_overflow, &zero);
    if (!o)
        return;
    if (!c && fp_insert(full, k, o, 0, len, gen, packets, syns))
        return;
    if (!scrub_fp_exact_totals) {
        o->packets += packets;
        return;
    }
    k->src_net[0] = 0;
    k->src_net[1] = 0;
    if (fp_bump(nosrc, k, o, 1, len, gen, packets, syns))
        return;
    k->dport = 0;
    k->proto = 0;
    k->size_bucket = 0;
    k->ttl_bucket = 0;
    k->unestablished = 0;
    if (!fp_bump(dst, k, o, 2, len, gen, packets, syns))
        o->packets += packets;
}

// Global so the verifier checks it once, not at every verdict site.
__attribute__((noinline)) int scrub_fingerprint(struct rule_pkt *p, __u32 dropped) {
    if (!p)
        return 0;
    __u32 key = CONFIG_KEY_FINGERPRINT;
    __u32 *genp = bpf_map_lookup_elem(&config_map, &key);
    if (!genp)
        return 0;
    __u32 gen = *genp;
    if (!gen)
        return 0;
    // Nobody knows whether a skipped packet belongs to a connection. The sampled
    // ones count for it.
    if (p->conn_skipped)
        return 0;
    // Random rather than every n-th packet, so periodic traffic is not
    // systematically missed or overcounted.
    __u32 mask = dropped ? scrub_fp_drop_sample_mask : scrub_fp_sample_mask;
    __u32 tuned = dropped ? p->fp_sample >> 4 : p->fp_sample & 0xF;
    if (tuned)
        mask = (1U << (tuned - 1)) - 1;
    // Sampled once already; only the rest of a higher rate is left to apply. Both
    // masks are 2^n - 1.
    __u32 sampled = p->conn_sampled ? scrub_conn_sample_mask : 0;
    if ((mask & ~sampled) && (bpf_get_prandom_u32() & mask & ~sampled))
        return 0;
    __u32 packets = (mask | sampled) + 1;

    struct fp_key k = {};
    __builtin_memcpy(k.dst, p->dst, 16);
    k.family = p->v6 != 0;
    // Packets of no connection are counted per destination only. Their sources
    // and ports are usually random, and would fill the map with single packets.
    if (!p->unestablished) {
        k.src_net[0] = p->src[0];
        if (p->v6)
            k.src_net[1] = p->src[1] & bpf_htonl(0xFFFF0000);
        else
            k.src_net[0] &= bpf_htonl(0xFFFFFF00);
        if (p->has_ports)
            k.dport = p->dport;
    }
    k.proto = p->proto;
    __u64 len = p->len;
    k.size_bucket = len < 128 ? 0 : len < 256 ? 1 : len < 512 ? 2 : len < 1024 ? 3 : 4;
    k.ttl_bucket = p->ttl_bucket;
    k.dropped = dropped != 0;
    k.unestablished = p->unestablished;
    __u32 syns = p->proto == IPPROTO_TCP && (p->tcp_flags & 0x12) == 0x02 ? packets : 0;

    if (gen & 1)
        fp_count(&fingerprints_a, &fingerprints_nosrc_a, &fingerprints_dst_a, &k, len * packets, gen, packets, syns);
    else
        fp_count(&fingerprints_b, &fingerprints_nosrc_b, &fingerprints_dst_b, &k, len * packets, gen, packets, syns);
    return 0;
}

// fp is 0 for packets that never reach the fingerprint stage (malformed).
static __always_inline int scrub_drop(struct xdp_md *ctx, struct rule_pkt *p, __u32 family, int fp) {
    if (fp)
        scrub_fingerprint(p, 1);
    return scrub_verdict(ctx, SCRUB_VERDICT_DROP, family, XDP_DROP);
}

// Puts the destination's tuning where the later stages look.
static __always_inline void scrub_tune(struct rule_pkt *p, struct rule_list *list) {
    p->fp_sample = list->tune.fp_sample;
    p->sc_mode = list->tune.sc_mode;
    p->hs_gate = list->tune.hs_gate;
}

#define RULE_VERDICT_NONE 0 // no rule, or under a rate limit: run the per-source checks
#define RULE_VERDICT_DROP 1
#define RULE_VERDICT_PASS 2 // skip the per-source checks

// Passes the sequence numbers along, since rule_pkt has no room for them: the
// IPv6 path is short of stack.
static __always_inline int scrub_conn_judge(struct rule_pkt *p, void *l4, void *data_end) {
    struct tcphdr *tcp = l4;
    if (!p->has_tcp || (void *)(tcp + 1) > data_end)
        return scrub_conn_state(p, 0, 0);
    return scrub_conn_state(p, bpf_ntohl(tcp->seq), bpf_ntohl(tcp->ack_seq));
}

// The node cannot tell an allowlisted source from someone faking its address,
// so DROP rules apply to it too. RATE_LIMIT rules match but do not limit it.
// l4 is the TCP header if p->has_tcp.
static __always_inline int scrub_eval_rules(struct xdp_md *ctx, struct rule_pkt *p, struct rule_list *list, __u64 now,
                                            void *l4, void *data_end, int is_monitor) {
    int m = scrub_match_rules(p, list);
    // Not called from scrub_match_rules: one call level more would exceed the
    // stack that nested BPF calls share.
    if (m > 0 && p->conn == CONN_UNKNOWN && (m & (RULE_ACTIONS - 1)) >= RULE_ACTION_DROP_UNESTABLISHED) {
        int conn = scrub_conn_judge(p, l4, data_end);
        p->conn = conn == CONN_UNESTABLISHED ? CONN_UNESTABLISHED : CONN_ESTABLISHED;
        m = scrub_match_rules(p, list);
        // Left to the cookie check, so it must get there: scrub_syncookie does
        // not check these packets, and a PASS rule skips it.
        if (conn == CONN_COOKIE_RST &&
            (!p->simple || is_monitor || p->allowlisted || (m > 0 && (m & (RULE_ACTIONS - 1)) == RULE_ACTION_PASS))) {
            conn_count(p, CONN_EV_UNESTABLISHED);
            p->conn = CONN_UNESTABLISHED;
            m = scrub_match_rules(p, list);
        }
    } else if (p->learn) {
        scrub_conn_judge(p, l4, data_end);
    }
    if (m <= 0)
        return RULE_VERDICT_NONE;
    __u32 action = m & (RULE_ACTIONS - 1);
    __u32 slot = ((__u32)m >> 3) - 1;
    // The source is dropped as blocked whatever a DROP or RATE_LIMIT says.
    if (p->blocked && action != RULE_ACTION_PASS)
        return RULE_VERDICT_NONE;

    int drop = action != RULE_ACTION_PASS;
    if (action == RULE_ACTION_RATE_LIMIT) {
        struct scrub_rule *r = bpf_map_lookup_elem(&scrub_rules, &slot);
        drop = r && !p->allowlisted && rule_over_rate(slot, r, now);
    }
    rule_count(slot, p->len, 1, drop && !is_monitor);
    if (!drop)
        return action == RULE_ACTION_PASS ? RULE_VERDICT_PASS : RULE_VERDICT_NONE;
    if (p->v6)
        emit_incident_v6(ctx, (struct in6_addr *)p->src, INCIDENT_RULE_MATCH, now);
    else
        emit_incident_v4(ctx, p->src[0], INCIDENT_RULE_MATCH, now);
    return is_monitor ? RULE_VERDICT_NONE : RULE_VERDICT_DROP;
}

// --- Scrub SYN cookies ---
//
// Replies bypass the node, so it cannot proxy handshakes. Instead it checks
// that a source receives packets sent to its address: an unverified source's
// SYN is answered from XDP with a SYN-ACK carrying a SYN cookie and is not
// forwarded, the client's answer to that SYN-ACK verifies the source, and the
// client's next SYN is forwarded as usual. Layouts are mirrored in
// pkg/collector/ebpf/syncookie.go.

// Compiled in only when the build's libbpf headers declare the Linux 6.6
// SYN cookie helpers (uapi ids 204-207). The loader refuses to enable
// cookies for objects compiled without them, instead of loading challenges
// that can never succeed; see pkg/collector/ebpf/loader.go.
#ifdef YEET_NO_SYNCOOKIE
volatile const __u8 scrub_syncookie_helpers = 0;
#else
volatile const __u8 scrub_syncookie_helpers = 1;
#endif

// Set by the loader. While 0 the verifier prunes every SYN cookie helper call,
// so kernels without them (< 6.0) still load xdp_scrub.
volatile const __u32 scrub_syncookies = 0;

#define CONFIG_KEY_SC_MODE    7
#define CONFIG_KEY_SC_SYN_PPS 8   // auto mode: SYNs per second, per CPU and destination
#define CONFIG_KEY_SC_TTL     9   // seconds a source stays verified
#define CONFIG_KEY_SC_STYLE   10
#define CONFIG_KEY_SC_MAX_PPS 11  // challenges per second, all CPUs together (0 = unlimited)
#define CONFIG_KEY_SC_TOTAL_PPS 15 // auto mode: SYNs per second, per CPU, to all quiet destinations (0 = off)

#define SC_MODE_AUTO 1
#define SC_MODE_ON   2

// OOS: the SYN-ACK acknowledges a sequence number the client never sent, so
// the client answers with a RST carrying the cookie and stays in SYN-SENT;
// its SYN retransmission then passes. RESET: a valid SYN-ACK, so the client
// completes the handshake with an ACK carrying the cookie; the node resets
// that connection and the application has to reconnect.
#define SC_STYLE_OOS   0
#define SC_STYLE_RESET 1

#define SC_EV_CHALLENGE   0
#define SC_EV_DRY_RUN     1
#define SC_EV_VALID       2
#define SC_EV_INVALID     3
#define SC_EV_PASSED      4
#define SC_EV_UNSUPPORTED 5
#define SC_EV_ERROR       6
#define SC_EV_ACTIVATED   7
#define SC_EV_SUPPRESSED  8
#define SC_EV_ACTIVATED_ALL 9
#define SC_EVENTS         10

#define SC_VERIFIED_SIZE  262144
#define SC_DST_SLOT_BITS  13
#define SC_DST_SLOTS      (1 << SC_DST_SLOT_BITS)
#define SC_ALL_SLOT       SC_DST_SLOTS // one more slot, for all destinations together
#define SC_HOLD_NS        (30ULL * 1000000000ULL)
#define SC_SEC_NS         1000000000ULL

#define SC_CONTINUE 0
#define SC_DROP     -1

#define SC_TCP_FIN 0x01
#define SC_TCP_SYN 0x02
#define SC_TCP_RST 0x04
#define SC_TCP_ACK 0x10

// Value: when the source was verified (bpf_ktime_get_ns).
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, SC_VERIFIED_SIZE);
    __type(key, __u32);
    __type(value, __u64);
} syncookie_verified_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, SC_VERIFIED_SIZE);
    __type(key, struct in6_addr);
    __type(value, __u64);
} syncookie_verified_v6 SEC(".maps");

// Which sources may be in the maps above, as a hashed set of bits. A lookup
// there is a likely cache miss, and a flood from random sources would make one
// per SYN to find nothing. Here a clear bit answers for it: such a source was
// not verified. A set bit proves nothing, as sources share bits.
//
// Each word holds 32 bits and, in its high half, the second it was last set in.
// If that is longer ago than the TTL, all its sources have expired: its bits no
// longer count, and the next source to set one clears the others.
#define SC_SEEN_BITS 22
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1 << (SC_SEEN_BITS - 5));
    __type(key, __u32);
    __type(value, __u64);
} syncookie_seen SEC(".maps");

struct sc_rate {
    __u64 window;
    __u64 count;
};

// Destinations hash into fixed slots rather than an LRU, which a flood
// spread over many destinations would insert into on every SYN. A collision
// only makes a destination share its neighbour's flood state.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, SC_DST_SLOTS + 1);
    __type(key, __u32);
    __type(value, struct sc_rate);
} syncookie_syn_rate SEC(".maps");

// Until when (bpf_ktime_get_ns) a slot is challenged in auto mode. Shared so
// a flood counted on one CPU protects the destination on all of them.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SC_DST_SLOTS + 1);
    __type(key, __u32);
    __type(value, __u64);
} syncookie_active SEC(".maps");

// Indexed family * SC_EVENTS + event.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2 * SC_EVENTS);
    __type(key, __u32);
    __type(value, __u64);
} syncookie_stats SEC(".maps");

static __always_inline void sc_count(__u32 family, __u32 ev) {
    __u32 idx = family * SC_EVENTS + ev;
    __u64 *c = bpf_map_lookup_elem(&syncookie_stats, &idx);
    if (c)
        (*c)++;
}

static __always_inline __u32 sc_cfg(__u32 key) {
    __u32 *v = bpf_map_lookup_elem(&config_map, &key);
    return v ? *v : 0;
}

// Whether a slot is challenged now. A SYN counts towards limit, the slot's SYNs
// per second and CPU, and starts or extends the challenges when it is over.
static __always_inline int sc_slot_active(__u32 slot, int syn, __u32 limit, __u32 family, __u32 ev, __u64 now) {
    __u64 *until = bpf_map_lookup_elem(&syncookie_active, &slot);
    if (!until)
        return 0;
    __u64 end = *(volatile __u64 *)until;
    if (syn) {
        struct sc_rate *r = bpf_map_lookup_elem(&syncookie_syn_rate, &slot);
        if (r) {
            __u64 window = now / SC_SEC_NS;
            if (r->window != window) {
                r->window = window;
                r->count = 0;
            }
            // Extended at most once a second, since every CPU writes the slot.
            // Of several CPUs at once only one does, so each start counts once;
            // the others read what it wrote.
            if (++r->count > limit && end + SC_SEC_NS < now + SC_HOLD_NS) {
                __u64 old = __sync_val_compare_and_swap(until, end, now + SC_HOLD_NS);
                if (old == end && end <= now)
                    sc_count(family, ev);
                end = old == end ? now + SC_HOLD_NS : old;
            }
        }
    }
    return end > now;
}

static __always_inline int sc_active(struct rule_pkt *p, int syn, __u64 now) {
    __u32 mode = p->sc_mode ? p->sc_mode - 1 : sc_cfg(CONFIG_KEY_SC_MODE);
    if (mode == SC_MODE_ON)
        return 1;
    if (mode != SC_MODE_AUTO)
        return 0;
    __u32 slot = ((p->dst[0] ^ p->dst[1] ^ p->dst[2] ^ p->dst[3]) * 0x9E3779B1u) >> (32 - SC_DST_SLOT_BITS);
    if (sc_slot_active(slot, syn, sc_cfg(CONFIG_KEY_SC_SYN_PPS), p->v6, SC_EV_ACTIVATED, now))
        return 1;
    // A flood spread thinly over many destinations stays below the threshold of
    // each. Only SYNs to slots that are not challenged on their own count here,
    // so a flood on a few destinations does not challenge all the others.
    __u32 total = sc_cfg(CONFIG_KEY_SC_TOTAL_PPS);
    return total && sc_slot_active(SC_ALL_SLOT, syn, total, p->v6, SC_EV_ACTIVATED_ALL, now);
}

// When the challenge budget is next empty (GCRA theoretical arrival time).
// One entry for all CPUs, so the cap holds however few RX queues a flood
// lands on; only challenge candidates touch it.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} syncookie_challenge_budget SEC(".maps");

// Burst allowance: a tenth of a second's budget, so any one second carries
// at most about 1.1x the cap (a fixed one-second window allows 2x across
// its boundary).
#define SC_CAP_BURST_NS (SC_SEC_NS / 10)

// Bounds challenge egress: every challenge is a SYN-ACK sent back towards
// the (often spoofed) source, which cloud and transit egress bill or police.
// A lost compare-and-swap means another CPU took the slot just then, so it
// suppresses rather than retries: contention can only under-send.
static __always_inline int sc_over_cap(__u64 now) {
    __u32 limit = sc_cfg(CONFIG_KEY_SC_MAX_PPS);
    if (limit == 0)
        return 0;
    __u32 zero = 0;
    __u64 *tat = bpf_map_lookup_elem(&syncookie_challenge_budget, &zero);
    if (!tat)
        return 0;
    __u64 old = *(volatile __u64 *)tat;
    __u64 base = old > now ? old : now;
    if (base - now > SC_CAP_BURST_NS)
        return 1;
    __u64 interval = SC_SEC_NS / limit;
    if (interval == 0)
        interval = 1;
    return __sync_val_compare_and_swap(tat, old, base + interval) != old;
}

// Returns the source's word in syncookie_seen and sets bit to its bit there.
static __always_inline __u64 *sc_seen(struct rule_pkt *p, __u64 *bit) {
    __u32 h = hash_v6(scrub_hash_keys[0], 1, (struct in6_addr *)p->src) >> (64 - SC_SEEN_BITS);
    *bit = 1ULL << (h & 31);
    h >>= 5;
    return bpf_map_lookup_elem(&syncookie_seen, &h);
}

static __always_inline void sc_set_seen(struct rule_pkt *p, __u64 now) {
    __u64 bit;
    __u64 *word = sc_seen(p, &bit);
    if (!word)
        return;
    __u64 sec = now / SC_SEC_NS;
    __u64 old = *(volatile __u64 *)word;
    __u64 keep = sec > (old >> 32) + sc_cfg(CONFIG_KEY_SC_TTL) ? 0 : old & 0xFFFFFFFF;
    if (sec < old >> 32) // now was read before another CPU's
        sec = old >> 32;
    // If another CPU was faster, the word is fresh and only lacks this bit.
    if (__sync_val_compare_and_swap(word, old, sec << 32 | keep | bit) != old)
        __sync_fetch_and_or(word, bit);
}

static __always_inline int sc_verified(struct rule_pkt *p, __u64 now) {
    __u64 bit;
    __u64 *word = sc_seen(p, &bit);
    if (word) {
        __u64 w = *(volatile __u64 *)word;
        if (!(w & bit) || now / SC_SEC_NS > (w >> 32) + sc_cfg(CONFIG_KEY_SC_TTL))
            return 0;
    }
    __u64 *t;
    if (p->v6)
        t = bpf_map_lookup_elem(&syncookie_verified_v6, p->src);
    else
        t = bpf_map_lookup_elem(&syncookie_verified_v4, &p->src[0]);
    // Signed: another CPU may have verified the source after now was read.
    return t && (__s64)(now - *t) < (__s64)sc_cfg(CONFIG_KEY_SC_TTL) * (__s64)SC_SEC_NS;
}

// The flags of an answer to an OOS challenge.
static __always_inline int sc_rst_answer(__u8 flags) {
    return (flags & (SC_TCP_SYN | SC_TCP_RST)) == SC_TCP_RST;
}

// A verified source has nothing left to answer: scrub_syncookie skips it.
static __always_inline int sc_awaits_rst(struct rule_pkt *p, __u64 now) {
    return scrub_syncookies && sc_rst_answer(p->tcp_flags) && sc_cfg(CONFIG_KEY_SC_STYLE) == SC_STYLE_OOS &&
           sc_active(p, 0, now) && !sc_verified(p, now);
}

// The headers of a reply are short and fully known, so adding their 32-bit words
// up here is cheaper than calling bpf_csum_diff. sum must not have wrapped.
static __always_inline __u16 sc_csum_fold(__u64 sum) {
    sum = (sum & 0xFFFFFFFF) + (sum >> 32);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    return (__u16)~sum;
}

// addrs is the sum of both addresses.
static __always_inline void sc_reply_tcp(struct tcphdr *tcp, __u32 seq, __u32 ack_seq, __u8 flags, __u64 addrs) {
    __be16 port = tcp->source;
    tcp->source = tcp->dest;
    tcp->dest = port;
    tcp->seq = bpf_htonl(seq);
    tcp->ack_seq = bpf_htonl(ack_seq);
    ((__u8 *)tcp)[12] = 5 << 4;
    ((__u8 *)tcp)[13] = flags;
    tcp->window = 0;
    tcp->urg_ptr = 0;
    // The fields left out are 0. The first term is the pseudo header's protocol
    // and length.
    tcp->check = sc_csum_fold(addrs + bpf_htonl((IPPROTO_TCP << 16) | sizeof(*tcp)) +
                              *(__be32 *)&tcp->source + tcp->seq + tcp->ack_seq +
                              bpf_htonl(5U << 28 | (__u32)flags << 16));
}

static __always_inline void sc_swap_eth(struct ethhdr *eth) {
    __u8 mac[ETH_ALEN];
    __builtin_memcpy(mac, eth->h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, mac, ETH_ALEN);
}

static __always_inline void sc_reply_v4(struct ethhdr *eth, struct iphdr *ip, struct tcphdr *tcp,
                                        __u32 seq, __u32 ack_seq, __u8 flags) {
    sc_swap_eth(eth);
    __be32 addr = ip->saddr;
    ip->saddr = ip->daddr;
    ip->daddr = addr;
    ip->tos = 0;
    ip->tot_len = bpf_htons(sizeof(struct iphdr) + sizeof(struct tcphdr));
    ip->id = 0;
    ip->frag_off = bpf_htons(0x4000); // DF
    ip->ttl = 64;
    __u64 addrs = (__u64)ip->saddr + ip->daddr;
    // Version and length, DF, TTL and protocol: the other fields are 0.
    ip->check = sc_csum_fold(addrs + bpf_htonl(0x45000000 | (sizeof(*ip) + sizeof(*tcp))) +
                             bpf_htonl(0x4000) + bpf_htonl(64 << 24 | IPPROTO_TCP << 16));

    sc_reply_tcp(tcp, seq, ack_seq, flags, addrs);
}

static __always_inline void sc_reply_v6(struct ethhdr *eth, struct ipv6hdr *ip6, struct tcphdr *tcp,
                                        __u32 seq, __u32 ack_seq, __u8 flags) {
    sc_swap_eth(eth);
    struct in6_addr addr = ip6->saddr;
    ip6->saddr = ip6->daddr;
    ip6->daddr = addr;
    *(__be32 *)ip6 = bpf_htonl(0x60000000);
    ip6->payload_len = bpf_htons(sizeof(*tcp));
    ip6->nexthdr = IPPROTO_TCP;
    ip6->hop_limit = 64;

    __u32 *s = ip6->saddr.in6_u.u6_addr32, *d = ip6->daddr.in6_u.u6_addr32;
    __u64 addrs = (__u64)s[0] + s[1] + s[2] + s[3] + d[0] + d[1] + d[2] + d[3];
    sc_reply_tcp(tcp, seq, ack_seq, flags, addrs);
}

// The cookie covers addresses, ports and, in RESET style, the client's ISN.
// OOS cannot use the ISN: the client's RST echoes only the acknowledgment
// number. Options are left out, so the cookie always encodes the default MSS;
// no connection ever uses it.
static __always_inline __s64 sc_gen_cookie(void *ip, struct tcphdr *tcp, const int v6, __u32 style) {
#ifdef YEET_NO_SYNCOOKIE
    // The build's libbpf headers do not declare the Linux 6.6 helpers; the
    // loader never enables cookies for such objects (scrub_syncookie_helpers).
    (void)ip; (void)tcp; (void)v6; (void)style;
    return -1;
#else
    struct tcphdr th;
    __builtin_memcpy(&th, tcp, sizeof(th));
    th.doff = 5;
    if (style == SC_STYLE_OOS)
        th.seq = 0;
    if (v6) {
        struct ipv6hdr iph;
        __builtin_memcpy(&iph, ip, sizeof(iph));
        return bpf_tcp_raw_gen_syncookie_ipv6(&iph, &th, sizeof(th));
    }
    struct iphdr iph;
    __builtin_memcpy(&iph, ip, sizeof(iph));
    return bpf_tcp_raw_gen_syncookie_ipv4(&iph, &th, sizeof(th));
#endif
}

static __always_inline int sc_check_cookie(void *ip, struct tcphdr *tcp, const int v6, __u32 style) {
#ifdef YEET_NO_SYNCOOKIE
    // See sc_gen_cookie: no helpers compiled in, no cookie can validate.
    (void)ip; (void)tcp; (void)v6; (void)style;
    return 0;
#else
    struct tcphdr th;
    __builtin_memcpy(&th, tcp, sizeof(th));
    // The check takes seq - 1 as the ISN and ack_seq - 1 as the cookie.
    if (style == SC_STYLE_OOS) {
        th.seq = bpf_htonl(1);
        th.ack_seq = bpf_htonl(bpf_ntohl(tcp->seq) + 1);
    }
    if (v6) {
        struct ipv6hdr iph;
        __builtin_memcpy(&iph, ip, sizeof(iph));
        return bpf_tcp_raw_check_syncookie_ipv6(&iph, &th) == 0;
    }
    struct iphdr iph;
    __builtin_memcpy(&iph, ip, sizeof(iph));
    return bpf_tcp_raw_check_syncookie_ipv4(&iph, &th) == 0;
#endif
}

static __always_inline void sc_reply(struct ethhdr *eth, void *ip, struct tcphdr *tcp, const int v6,
                                     __u32 seq, __u32 ack_seq, __u8 flags) {
    if (v6)
        sc_reply_v6(eth, ip, tcp, seq, ack_seq, flags);
    else
        sc_reply_v4(eth, ip, tcp, seq, ack_seq, flags);
}

// Inlined once per family so every header offset is a constant.
static __always_inline int sc_handle(struct rule_pkt *p, struct ethhdr *eth, void *ip, struct tcphdr *tcp,
                                     const int v6, int reply_len, int syn, __u32 style, __u64 now) {
    if (syn) {
        // The source is unverified, so a SYN over the cap is dropped, not
        // forwarded; the client's retransmission may get a challenge.
        if (sc_over_cap(now)) {
            sc_count(v6, SC_EV_SUPPRESSED);
            return SC_DROP;
        }
        __s64 cookie = sc_gen_cookie(ip, tcp, v6, style);
        if (cookie < 0) {
            sc_count(v6, SC_EV_ERROR);
            return SC_CONTINUE;
        }
        __u32 ack_seq = style == SC_STYLE_OOS ? (__u32)cookie : bpf_ntohl(tcp->seq) + 1;
        sc_reply(eth, ip, tcp, v6, (__u32)cookie, ack_seq, SC_TCP_SYN | SC_TCP_ACK);
        sc_count(v6, SC_EV_CHALLENGE);
        return reply_len;
    }

    // Only the bare ACK that completes a handshake can answer a RESET-style
    // challenge; skipping data segments keeps bulk uploads cheap.
    __u32 ip_len = v6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
    if (style == SC_STYLE_RESET && p->len != ip_len + tcp->doff * 4)
        return SC_CONTINUE;
    if (!sc_check_cookie(ip, tcp, v6, style)) {
        sc_count(v6, SC_EV_INVALID);
        return SC_CONTINUE;
    }
    if (v6)
        bpf_map_update_elem(&syncookie_verified_v6, p->src, &now, BPF_ANY);
    else
        bpf_map_update_elem(&syncookie_verified_v4, &p->src[0], &now, BPF_ANY);
    sc_set_seen(p, now);
    sc_count(v6, SC_EV_VALID);
    if (style == SC_STYLE_OOS)
        return SC_DROP;
    // The server never saw this connection.
    sc_reply(eth, ip, tcp, v6, bpf_ntohl(tcp->ack_seq), 0, SC_TCP_RST);
    return reply_len;
}

// Returns SC_CONTINUE, SC_DROP, or the length of the reply frame the caller
// transmits (the caller trims the frame, which invalidates packet pointers).
// p->simple: TCP directly follows a 20-byte IPv4 or a 40-byte IPv6 header and
// the packet is not a fragment; only such SYNs can be answered. Global so
// the verifier checks it once.
__attribute__((noinline)) int scrub_syncookie(struct xdp_md *ctx, struct rule_pkt *p, __u32 l3_off,
                                              __u64 now, int is_monitor) {
    if (!scrub_syncookies || !ctx || !p)
        return SC_CONTINUE;
    __u8 flags = p->tcp_flags;
    __u32 style = sc_cfg(CONFIG_KEY_SC_STYLE);
    int syn = (flags & (SC_TCP_SYN | SC_TCP_ACK | SC_TCP_RST)) == SC_TCP_SYN;
    int answer;
    if (style == SC_STYLE_RESET)
        answer = (flags & (SC_TCP_SYN | SC_TCP_ACK | SC_TCP_RST | SC_TCP_FIN)) == SC_TCP_ACK;
    else
        answer = sc_rst_answer(flags);
    if (!syn && !answer)
        return SC_CONTINUE;

    __u32 family = p->v6 ? 1 : 0;
    if (!sc_active(p, syn, now))
        return SC_CONTINUE;
    if (sc_verified(p, now)) {
        if (syn)
            sc_count(family, SC_EV_PASSED);
        return SC_CONTINUE;
    }
    // Nothing was challenged in monitor mode, so there is no answer to check.
    if (is_monitor) {
        if (syn)
            sc_count(family, sc_over_cap(now) ? SC_EV_SUPPRESSED : SC_EV_DRY_RUN);
        return SC_CONTINUE;
    }
    if (!p->simple) {
        if (!syn)
            return SC_CONTINUE;
        sc_count(family, SC_EV_UNSUPPORTED);
        return SC_DROP;
    }

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return SC_CONTINUE;
    __u64 off = l3_off;
    asm volatile("%0 &= 0x3f" : "+r"(off));
    if (p->v6) {
        struct ipv6hdr *ip6 = data + off;
        struct tcphdr *tcp = (void *)(ip6 + 1);
        if ((void *)(tcp + 1) > data_end)
            return SC_CONTINUE;
        return sc_handle(p, eth, ip6, tcp, 1, off + sizeof(*ip6) + sizeof(*tcp), syn, style, now);
    }
    struct iphdr *ip = data + off;
    struct tcphdr *tcp = (void *)(ip + 1);
    if ((void *)(tcp + 1) > data_end)
        return SC_CONTINUE;
    return sc_handle(p, eth, ip, tcp, 0, off + sizeof(*ip) + sizeof(*tcp), syn, style, now);
}

// Challenges and RESET-style answers count as drops: the server never sees
// them.
static __always_inline int scrub_reply(struct xdp_md *ctx, struct rule_pkt *p, __u32 family, int len) {
    scrub_fingerprint(p, 1);
    scrub_verdict(ctx, SCRUB_VERDICT_DROP, family, XDP_TX);
    long excess = (long)(ctx->data_end - ctx->data) - len;
    // On failure the IP length still says where the reply ends.
    if (excess > 0)
        bpf_xdp_adjust_tail(ctx, -excess);
    return XDP_TX;
}

static __always_inline int scrub_allowlisted_v4(__u32 saddr, __u32 empty) {
    return !(empty & SCRUB_EMPTY_ALLOWLIST_V4) && source_allowlisted_v4(saddr);
}

static __always_inline int scrub_allowlisted_v6(struct lpm_key_v6 *src, __u32 empty) {
    return !(empty & SCRUB_EMPTY_ALLOWLIST_V6) && bpf_map_lookup_elem(&allowlist_v6, src);
}

static __always_inline int scrub_ipv4(struct xdp_md *ctx, struct ethhdr *eth, void *l3, void *data_end,
                                      __u32 l3_off, int tagged, int is_monitor) {
    struct iphdr *ip = l3;
    if ((void *)(ip + 1) > data_end || ip->version != 4 || ip->ihl < 5)
        return scrub_malformed(ctx, SCRUB_FAMILY_V4, is_monitor);
    // Its ports and flags are outside the frame, so no rule on them can match.
    if ((void *)ip + ip->ihl * 4 > data_end) {
        emit_incident_v4(ctx, ip->saddr, INCIDENT_MALFORMED, bpf_ktime_get_ns());
        return scrub_malformed(ctx, SCRUB_FAMILY_V4, is_monitor);
    }

    __u32 daddr = ip->daddr;
    if (scrub_link_scope_v4(daddr))
        return scrub_verdict(ctx, SCRUB_VERDICT_LOCAL, SCRUB_FAMILY_V4, XDP_PASS);

    __u64 now = bpf_ktime_get_ns();
    __u32 saddr = ip->saddr;
    __u32 empty = scrub_empty_tables();
    // The node's own addresses (BGP, SSH, VIPs) get the operator's block
    // decisions but not the rate limits, which are sized for forwarded
    // traffic and would throttle the control plane.
    if (bpf_map_lookup_elem(&local_addrs_v4, &daddr)) {
        if (!scrub_allowlisted_v4(saddr, empty)) {
            int hit = scrub_src_lookup_v4(saddr, empty, &is_monitor);
            if (hit)
                scrub_src_report_v4(ctx, saddr, hit, now);
            if (hit && !is_monitor)
                return scrub_verdict(ctx, SCRUB_VERDICT_DROP, SCRUB_FAMILY_V4, XDP_DROP);
        }
        return scrub_verdict(ctx, SCRUB_VERDICT_LOCAL, SCRUB_FAMILY_V4, XDP_PASS);
    }

    // Before the allowlist and rules: neither can make such a source real.
    // Monitor mode keeps forwarding, since the kernel would drop the packet.
    if (scrub_bogus_src_v4(saddr, daddr)) {
        emit_incident_v4(ctx, saddr, INCIDENT_MALFORMED, now);
        if (!is_monitor)
            return scrub_verdict(ctx, SCRUB_VERDICT_DROP, SCRUB_FAMILY_V4, XDP_DROP);
    }

    // Allowlisted sources are not tracked; userspace would never report them.
    int track = 0;
    __u16 hs_gate = 0;
    // The block ends rp's lifetime before hs starts, so both can use the same
    // stack: this call chain is close to the verifier's 512-byte limit.
    {
        struct rule_pkt rp = {};
        rp.allowlisted = scrub_allowlisted_v4(saddr, empty);
        rule_pkt_v4(&rp, ip, data_end);
        rp.ttl_bucket = ip->ttl >> 5;
        // A MONITOR policy protects the source from everything but the rules.
        int src_monitor = is_monitor;
        int hit = 0, src_known = 0;
        int rv = RULE_VERDICT_NONE;
        struct rule_list *list = NULL;
        if (!(empty & SCRUB_EMPTY_RULES_V4))
            list = scrub_rule_list(&rp);
        if (list) {
            scrub_tune(&rp, list);
            if (!rp.allowlisted && list->count > RULES_BEFORE_SRC) {
                hit = scrub_src_lookup_v4(saddr, empty, &src_monitor);
                rp.blocked = hit && !src_monitor;
                src_known = 1;
            }
            rv = scrub_eval_rules(ctx, &rp, list, now, (void *)ip + ip->ihl * 4, data_end, is_monitor);
        }
        if (rv == RULE_VERDICT_DROP)
            return scrub_drop(ctx, &rp, SCRUB_FAMILY_V4, 1);
        if (!rp.allowlisted) {
            if (rv != RULE_VERDICT_PASS) {
                if (!src_known)
                    hit = scrub_src_lookup_v4(saddr, empty, &src_monitor);
                is_monitor = src_monitor;
                if (hit)
                    scrub_src_report_v4(ctx, saddr, hit, now);
                if (hit && !is_monitor)
                    return scrub_drop(ctx, &rp, SCRUB_FAMILY_V4, 1);
            }
            // CHECK_STOP (TCP header not locatable) forwards, as host mode passes
            // it: dropping would break fragmented TCP whose later fragments carry
            // no header.
            if (rv != RULE_VERDICT_PASS &&
                check_l4_v4(ctx, ip, data_end, saddr, now, is_monitor, 1) == CHECK_DROP)
                return scrub_drop(ctx, &rp, SCRUB_FAMILY_V4, 1);
            if (scrub_syncookies && rv != RULE_VERDICT_PASS && rp.has_tcp) {
                int sc = scrub_syncookie(ctx, &rp, l3_off, now, is_monitor);
                if (sc == SC_DROP)
                    return scrub_drop(ctx, &rp, SCRUB_FAMILY_V4, 1);
                if (sc > 0)
                    return scrub_reply(ctx, &rp, SCRUB_FAMILY_V4, sc);
            }
            track = 1;
        }

        scrub_fingerprint(&rp, 0);
        hs_gate = rp.hs_gate;
    }

    struct scrub_hs hs = {};
    if (track) {
        hs.tune = hs_gate;
        scrub_hs_prepare_v4(&hs, ip, data_end, now);
        scrub_hs_close(&scrub_handshakes, &hs);
    }
    return scrub_forward_v4(ctx, eth, ip, tagged, is_monitor, &hs, now);
}

static __always_inline int scrub_ipv6(struct xdp_md *ctx, struct ethhdr *eth, void *l3, void *data_end,
                                      __u32 l3_off, int tagged, int is_monitor) {
    struct ipv6hdr *ip6 = l3;
    if ((void *)(ip6 + 1) > data_end || ip6->version != 6)
        return scrub_malformed(ctx, SCRUB_FAMILY_V6, is_monitor);

    // Pointers into the packet, not copies: with SYN cookies on, this function,
    // xdp_scrub and scrub_syncookie share 512 bytes of stack, and older
    // verifiers (Linux 6.8 and before) round each up to 32 bytes.
    struct in6_addr *saddr = &ip6->saddr, *daddr = &ip6->daddr;
    if (scrub_link_scope_v6(daddr))
        return scrub_verdict(ctx, SCRUB_VERDICT_LOCAL, SCRUB_FAMILY_V6, XDP_PASS);

    __u64 now = bpf_ktime_get_ns();
    __u32 empty = scrub_empty_tables();
    if (bpf_map_lookup_elem(&local_addrs_v6, daddr)) {
        struct lpm_key_v6 src = { .prefixlen = 128 };
        __builtin_memcpy(src.data, saddr, 16);
        if (!scrub_is_nd(ip6, data_end) && !scrub_allowlisted_v6(&src, empty)) {
            int hit = scrub_src_lookup_v6(&src, empty, &is_monitor);
            if (hit)
                scrub_src_report_v6(ctx, saddr, hit, now);
            if (hit && !is_monitor)
                return scrub_verdict(ctx, SCRUB_VERDICT_DROP, SCRUB_FAMILY_V6, XDP_DROP);
        }
        return scrub_verdict(ctx, SCRUB_VERDICT_LOCAL, SCRUB_FAMILY_V6, XDP_PASS);
    }

    if (scrub_bogus_src_v6(saddr, daddr)) { // see scrub_ipv4
        emit_incident_v6(ctx, saddr, INCIDENT_MALFORMED, now);
        if (!is_monitor)
            return scrub_verdict(ctx, SCRUB_VERDICT_DROP, SCRUB_FAMILY_V6, XDP_DROP);
    }

    __u8 l4_proto = 0;
    void *l4_hdr = (void *)(ip6 + 1);
    __u8 is_frag = 0;
    __u8 n_ext = 0;
    int l4_ok = parse_ipv6_l4_xdp(ctx, ip6, l3_off, &l4_proto, &l4_hdr, &is_frag, &n_ext) == 0;
    // Allowlisted sources are not tracked; userspace would never report them.
    int track = 0;
    __u16 hs_gate = 0;
    // The block ends rp's lifetime before hs starts, so both can use the same
    // stack: this call chain is close to the verifier's 512-byte limit.
    {
        struct lpm_key_v6 src = { .prefixlen = 128 };
        __builtin_memcpy(src.data, saddr, 16);
        // Rules and fingerprints use L4 fields, so they only see packets whose
        // header chain parsed; a malformed chain keeps its host-mode handling.
        struct rule_pkt rp = {};
        rp.allowlisted = scrub_allowlisted_v6(&src, empty);
        if (l4_ok) {
            rule_pkt_v6(&rp, ip6, l4_proto, l4_hdr, is_frag, data_end);
            rp.ttl_bucket = ip6->hop_limit >> 5;
        } else if (rp.allowlisted) {
            rule_pkt_v6(&rp, ip6, IPPROTO_NONE, ip6 + 1, 0, data_end);
            rp.hidden = RULE_HIDDEN_L4 | RULE_HIDDEN_PROTO | RULE_HIDDEN_FRAG;
        }
        int src_monitor = is_monitor;
        int hit = 0, src_known = 0;
        int rv = RULE_VERDICT_NONE;
        struct rule_list *list = NULL;
        if ((l4_ok || rp.allowlisted) && !(empty & SCRUB_EMPTY_RULES_V6))
            list = scrub_rule_list(&rp);
        if (list) {
            scrub_tune(&rp, list);
            if (!rp.allowlisted && list->count > RULES_BEFORE_SRC) {
                hit = scrub_src_lookup_v6(&src, empty, &src_monitor);
                rp.blocked = hit && !src_monitor;
                src_known = 1;
            }
            rv = scrub_eval_rules(ctx, &rp, list, now, l4_hdr, data_end, is_monitor);
        }
        if (rv == RULE_VERDICT_DROP)
            return scrub_drop(ctx, &rp, SCRUB_FAMILY_V6, l4_ok);
        if (!rp.allowlisted) {
            if (rv != RULE_VERDICT_PASS) {
                if (!src_known)
                    hit = scrub_src_lookup_v6(&src, empty, &src_monitor);
                is_monitor = src_monitor;
                if (hit)
                    scrub_src_report_v6(ctx, saddr, hit, now);
                if (hit && !is_monitor)
                    return scrub_drop(ctx, &rp, SCRUB_FAMILY_V6, l4_ok);
                if (!l4_ok) {
                    emit_incident_v6(ctx, saddr, INCIDENT_MALFORMED, now);
                    return scrub_malformed(ctx, SCRUB_FAMILY_V6, is_monitor);
                }
                if (check_l4_v6(ctx, l4_proto, l4_hdr, is_frag, data_end, saddr, now, ip6->hop_limit, is_monitor, 1) == CHECK_DROP)
                    return scrub_drop(ctx, &rp, SCRUB_FAMILY_V6, 1);
            }
            if (scrub_syncookies && rv != RULE_VERDICT_PASS && rp.has_tcp) {
                int sc = scrub_syncookie(ctx, &rp, l3_off, now, is_monitor);
                if (sc == SC_DROP)
                    return scrub_drop(ctx, &rp, SCRUB_FAMILY_V6, 1);
                if (sc > 0)
                    return scrub_reply(ctx, &rp, SCRUB_FAMILY_V6, sc);
            }
            track = l4_proto == IPPROTO_TCP;
        }

        if (l4_ok)
            scrub_fingerprint(&rp, 0);
        hs_gate = rp.hs_gate;
    }

    struct scrub_hs hs = {};
    if (track) {
        hs.tune = hs_gate;
        scrub_hs_prepare_v6(&hs, ip6, l4_hdr, data_end, now);
        scrub_hs_close(&scrub_handshakes_v6, &hs);
    }
    return scrub_forward_v6(ctx, eth, ip6, tagged, is_monitor, &hs, now);
}

// Per-family entry points, global so each is verified once from a clean
// state instead of once per Ethernet/VLAN parse path.
__attribute__((noinline)) int scrub_ipv4_entry(struct xdp_md *ctx, __u32 l3_off, int tagged, int is_monitor) {
    if (!ctx)
        return XDP_ABORTED;
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_ABORTED;
    // Bound the offset in asm: clang drops a C-level mask or check it can
    // prove redundant, leaving the verifier an unbounded packet offset. Callers
    // pass the offset parse_eth_vlan produced, at most eth + 2 parsed VLAN tags
    // = 26 bytes, so masking to 6 bits keeps every legal value.
    __u64 off = l3_off;
    asm volatile("%0 &= 0x3f" : "+r"(off));
    return scrub_ipv4(ctx, eth, data + off, data_end, off, tagged, is_monitor);
}

__attribute__((noinline)) int scrub_ipv6_entry(struct xdp_md *ctx, __u32 l3_off, int tagged, int is_monitor) {
    if (!ctx)
        return XDP_ABORTED;
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_ABORTED;
    // Bound the offset in asm: clang drops a C-level mask or check it can
    // prove redundant, leaving the verifier an unbounded packet offset. Callers
    // pass the offset parse_eth_vlan produced, at most eth + 2 parsed VLAN tags
    // = 26 bytes, so masking to 6 bits keeps every legal value.
    __u64 off = l3_off;
    asm volatile("%0 &= 0x3f" : "+r"(off));
    return scrub_ipv6(ctx, eth, data + off, data_end, off, tagged, is_monitor);
}

SEC("xdp")
int xdp_scrub(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    int is_monitor = monitor_mode_enabled();

    __u16 h_proto = 0;
    void *cursor = data;
    if (parse_eth_vlan(data, data_end, &h_proto, &cursor) < 0 || is_vlan_proto(h_proto))
        return scrub_malformed(ctx, SCRUB_FAMILY_OTHER, is_monitor);
    int tagged = cursor != data + sizeof(struct ethhdr);

    if (h_proto == bpf_htons(ETH_P_IP))
        return scrub_ipv4_entry(ctx, cursor - data, tagged, is_monitor);
    if (h_proto == bpf_htons(ETH_P_IPV6))
        return scrub_ipv6_entry(ctx, cursor - data, tagged, is_monitor);

    // ARP and other non-IP frames: the kernel never forwards them, and the
    // edge router cannot reach the node without ARP replies.
    return scrub_verdict(ctx, SCRUB_VERDICT_LOCAL, SCRUB_FAMILY_OTHER, XDP_PASS);
}

// Several drivers (ixgbe, i40e, veth) only transmit XDP_REDIRECT frames on a
// port that has an XDP program attached.
SEC("xdp")
int xdp_pass_inside(struct xdp_md *ctx) {
    return XDP_PASS;
}

// --- TC Ingress (SYN Monitor) ---

SEC("classifier/ingress")
int tc_ingress_syn_monitor(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    // Same shared VLAN cursor as XDP, so VLAN-tagged (802.1Q/802.1AD) IPv4
    // and IPv6 TCP is visible to handshake/JA4T/JA4L monitoring. Frames
    // stacked with more tags than parse_eth_vlan walks keep h_proto a VLAN
    // ethertype and fall through to TC_ACT_OK uninspected.
    __u16 h_proto = 0;
    void *cursor = data;
    if (parse_eth_vlan(data, data_end, &h_proto, &cursor) < 0) return TC_ACT_OK;

    if (h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = cursor;
        if ((void *)(ip + 1) > data_end) return TC_ACT_OK;

        if (ip->protocol != IPPROTO_TCP) return TC_ACT_OK;

        struct tcphdr *tcp = ipv4_tcp_header(ip, data_end);
        if (!tcp) return TC_ACT_OK;

        if (tcp->syn && !tcp->ack) {
            struct tcp_session_key key = {};
            key.saddr = ip->saddr;
            key.daddr = ip->daddr;
            key.sport = tcp->source;
            key.dport = tcp->dest;

            __u64 now = bpf_ktime_get_ns();
            // Sample per-SYN JA4T emits to the per-CPU budget so a SYN flood
            // cannot saturate the perf ring. Checked first so a flood skips
            // building the event; handshake tracking below runs for every SYN.
            if (emit_allowed(&event_budget, now)) {
                // Submit for JA4T Analysis
                __u16 pkt_len = (__u16)(data_end - data);

                // Limit capture size to avoid overhead (e.g. 128 bytes usually enough for TCP options)
                __u16 capture_len = pkt_len;
                if (capture_len > 128) capture_len = 128;

                __u64 flags = BPF_F_CURRENT_CPU | ((__u64)capture_len << 32);

                // Limited metadata
                struct event_metadata meta = {};
                meta.saddr_v4 = ip->saddr;
                meta.is_v6 = 0;
                meta.sport = tcp->source;
                meta.dport = tcp->dest;
                meta.protocol = IPPROTO_TCP;
                meta.type = 1; // JA4T
                meta.window = bpf_ntohs(tcp->window);
                meta.len = pkt_len;
                meta.rtt_us = 0;
                meta.ttl = ip->ttl;
                meta.seq = bpf_ntohl(tcp->seq);
                meta.tcp_flags = (tcp->fin) | (tcp->syn << 1) | (tcp->rst << 2) |
                                (tcp->psh << 3) | (tcp->ack << 4) | (tcp->urg << 5);

                // MSS parsing disabled for now (eBPF verifier complexity)
                meta.mss = 0;

                // TCP timestamp parsing - ENABLED for clock skew detection.
                // Uses the IHL-correct header; the option walk in
                // parse_tcp_timestamp is bounded (TCP_TS_MAX_OPTIONS) so the
                // variable IHL base does not blow the verifier's instruction budget.
                __u32 ts_val = 0, ts_ecr = 0;
                if (parse_tcp_timestamp(tcp, data_end, &ts_val, &ts_ecr)) {
                    meta.has_timestamp = 1;
                    meta.ts_val = ts_val;
                    meta.ts_ecr = ts_ecr;
                } else {
                    meta.has_timestamp = 0;
                    meta.ts_val = 0;
                    meta.ts_ecr = 0;
                }

                // IPv6 extension headers (always 0 for IPv4)
                meta.ipv6_ext_headers = 0;

                bpf_perf_event_output(skb, &events, flags, &meta, sizeof(meta));
            }

            struct handshake_status *existing = bpf_map_lookup_elem(&pending_handshakes, &key);
            if (!existing) {
                struct handshake_status status = {};
                status.begin_time = now;
                status.synack_sent = 0;
                bpf_map_update_elem(&pending_handshakes, &key, &status, BPF_ANY);
            }
        }
        else if (tcp->ack && !tcp->syn) {
            struct tcp_session_key key = {};
            key.saddr = ip->saddr;
            key.daddr = ip->daddr;
            key.sport = tcp->source;
            key.dport = tcp->dest;
            
            struct handshake_status *existing = bpf_map_lookup_elem(&pending_handshakes, &key);
            if (existing && existing->synack_sent) {
                // Calculate RTT
                if (existing->synack_time > 0) {
                     __u64 now = bpf_ktime_get_ns();
                     if (now > existing->synack_time) {
                         __u64 rtt_ns = now - existing->synack_time;
                         struct event_metadata meta = {};
                         meta.saddr_v4 = ip->saddr;
                         meta.is_v6 = 0;
                         meta.sport = tcp->source;
                         meta.dport = tcp->dest;
                         meta.protocol = IPPROTO_TCP;
                         meta.type = 2; // JA4L / RTT
                         meta.rtt_us = (__u32)(rtt_ns / 1000);
                         meta.ttl = ip->ttl;
                         
                         bpf_perf_event_output(skb, &events, BPF_F_CURRENT_CPU, &meta, sizeof(meta));
                     }
                }
                bpf_map_delete_elem(&pending_handshakes, &key);
            }
        }
    } else if (h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = cursor;
        if ((void *)(ip6 + 1) > data_end) return TC_ACT_OK;

        // Locate the TCP header behind any extension headers with the same
        // walker XDP uses; dispatching on ip6->nexthdr alone lets one Hop-by-
        // Hop/Routing/Destination-Options header hide the TCP segment from
        // JA4T/JA4L and handshake tracking. The direct case keeps the fixed-
        // offset TCP pointer so the option walk for the timestamp stays
        // verifiable (a walker-produced variable-offset TCP pointer entering
        // the per-byte option copy loop is rejected); the timestamp is parsed
        // on both paths either way, so flags, window, seq, JA4T, JA4L and
        // handshake tracking all work behind extension headers too.
        struct tcphdr *tcp;
        int tcp_fixed = ip6->nexthdr == IPPROTO_TCP;
        __u8 n_ext = 0;
        if (tcp_fixed) {
            tcp = (void *)(ip6 + 1);
        } else {
            __u8 l4_proto = 0;
            void *l4_hdr = (void *)(ip6 + 1);
            __u8 is_frag = 0;
            if (parse_ipv6_l4_skb(skb, ip6, cursor - data, &l4_proto, &l4_hdr, &is_frag, &n_ext) < 0)
                return TC_ACT_OK;
            if (l4_proto != IPPROTO_TCP) return TC_ACT_OK;
            tcp = l4_hdr;
        }
        if ((void *)(tcp + 1) > data_end) return TC_ACT_OK;

        if (tcp->syn && !tcp->ack) {
            struct tcp_session_key_v6 key = {};
            key.saddr = ip6->saddr;
            key.daddr = ip6->daddr;
            key.sport = tcp->source;
            key.dport = tcp->dest;
            
            __u64 now = bpf_ktime_get_ns();
            // Budget first, as for IPv4.
            if (emit_allowed(&event_budget, now)) {
                // JA4T V6
                __u16 pkt_len = (__u16)(data_end - data);
                __u16 capture_len = pkt_len;
                if (capture_len > 128) capture_len = 128;

                __u64 flags = BPF_F_CURRENT_CPU | ((__u64)capture_len << 32);

                struct event_metadata meta = {};
                // We can't fit v6 saddr in u32 saddr field easily without changing struct.
                // Reuse saddr as "0" to indicate v6 and let userspace parse from payload?
                // Or use perf_event's raw data which includes IP header.
                meta.type = 1;
                meta.protocol = IPPROTO_TCP;
                meta.window = bpf_ntohs(tcp->window);
                meta.len = pkt_len;
                meta.rtt_us = 0;

                // V6 Handling
                __builtin_memcpy(meta.saddr_v6, &ip6->saddr, 16);
                meta.is_v6 = 1;
                meta.saddr_v4 = 0;
                meta.ttl = ip6->hop_limit;
                meta.seq = bpf_ntohl(tcp->seq);
                meta.tcp_flags = (tcp->fin) | (tcp->syn << 1) | (tcp->rst << 2) |
                                (tcp->psh << 3) | (tcp->ack << 4) | (tcp->urg << 5);

                // MSS parsing disabled for now (eBPF verifier complexity)
                meta.mss = 0;

                // TCP timestamp parsing - ENABLED for clock skew detection
                __u32 ts_val = 0, ts_ecr = 0;
                if (parse_tcp_timestamp(tcp, data_end, &ts_val, &ts_ecr)) {
                    meta.has_timestamp = 1;
                    meta.ts_val = ts_val;
                    meta.ts_ecr = ts_ecr;
                } else {
                    meta.has_timestamp = 0;
                    meta.ts_val = 0;
                    meta.ts_ecr = 0;
                }

                // Count of IPv6 extension headers the walker consumed
                meta.ipv6_ext_headers = n_ext;

                bpf_perf_event_output(skb, &events, flags, &meta, sizeof(meta));
            }

            struct handshake_status *existing = bpf_map_lookup_elem(&pending_handshakes_v6, &key);
            if (!existing) {
                struct handshake_status status = {};
                status.begin_time = now;
                status.synack_sent = 0;
                bpf_map_update_elem(&pending_handshakes_v6, &key, &status, BPF_ANY);
            }
        }
        else if (tcp->ack && !tcp->syn) {
            struct tcp_session_key_v6 key = {};
            key.saddr = ip6->saddr;
            key.daddr = ip6->daddr;
            key.sport = tcp->source;
            key.dport = tcp->dest;
            
            struct handshake_status *existing = bpf_map_lookup_elem(&pending_handshakes_v6, &key);
            if (existing && existing->synack_sent) {
                 if (existing->synack_time > 0) {
                     __u64 now = bpf_ktime_get_ns();
                     if (now > existing->synack_time) {
                         __u64 rtt_ns = now - existing->synack_time;
                         struct event_metadata meta = {};
                         __builtin_memcpy(meta.saddr_v6, &ip6->saddr, 16);
                         meta.is_v6 = 1; 
                         meta.saddr_v4 = 0;
                         meta.sport = tcp->source;
                         meta.dport = tcp->dest;
                         meta.protocol = IPPROTO_TCP;
                         meta.type = 2; // JA4L / RTT
                         meta.rtt_us = (__u32)(rtt_ns / 1000);
                         meta.ttl = ip6->hop_limit;
                         
                         bpf_perf_event_output(skb, &events, BPF_F_CURRENT_CPU, &meta, sizeof(meta));
                     }
                }
                bpf_map_delete_elem(&pending_handshakes_v6, &key);
            }
        }
    }
    return TC_ACT_OK;
}

// --- TC Egress ---

SEC("classifier/egress")
int tc_egress_synack_monitor(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    // Same shared VLAN cursor as TC ingress.
    __u16 h_proto = 0;
    void *cursor = data;
    if (parse_eth_vlan(data, data_end, &h_proto, &cursor) < 0) return TC_ACT_OK;

    // Looked up once per packet rather than once per address family so the
    // config_map lookup is not duplicated on both branches.
    int account = egress_accounting_enabled();
    __u64 pkt_len = skb->len;

    if (h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = cursor;
        if ((void *)(ip + 1) > data_end) return TC_ACT_OK;

        if (ip->protocol != IPPROTO_TCP) return TC_ACT_OK;

        // Account before parsing the TCP header: a packet whose header is not
        // in the linear data still carries payload bytes to the client, and
        // dropping it from the count would understate exactly the large
        // segmented transfers this counter exists to measure.
        if (account) account_egress_v4(ip->daddr, pkt_len);

        struct tcphdr *tcp = ipv4_tcp_header(ip, data_end);
        if (!tcp) return TC_ACT_OK;

        if (tcp->syn && tcp->ack) {
            struct tcp_session_key key = {};
            key.saddr = ip->daddr; 
            key.daddr = ip->saddr; 
            key.sport = tcp->dest; 
            key.dport = tcp->source; 

            struct handshake_status *existing = bpf_map_lookup_elem(&pending_handshakes, &key);
            if (existing) {
                existing->synack_sent = 1;
                existing->synack_time = bpf_ktime_get_ns();
            }
        }
    } else if (h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = cursor;
        if ((void *)(ip6 + 1) > data_end) return TC_ACT_OK;

        // Locate the TCP header behind any extension headers with the same
        // walker TC ingress uses, so SYN-ACK handshake completion of
        // ext-header-wrapped connections is tracked.
        __u8 l4_proto = 0;
        void *l4_hdr = (void *)(ip6 + 1);
        __u8 is_frag = 0;
        __u8 n_ext = 0;
        if (parse_ipv6_l4_skb(skb, ip6, cursor - data, &l4_proto, &l4_hdr, &is_frag, &n_ext) < 0)
            return TC_ACT_OK;
        if (l4_proto != IPPROTO_TCP) return TC_ACT_OK;

        if (account) account_egress_v6(&ip6->daddr, pkt_len);

        struct tcphdr *tcp = l4_hdr;
        if ((void *)(tcp + 1) > data_end) return TC_ACT_OK;

        if (tcp->syn && tcp->ack) {
            struct tcp_session_key_v6 key = {};
            key.saddr = ip6->daddr; 
            key.daddr = ip6->saddr; 
            key.sport = tcp->dest; 
            key.dport = tcp->source; 

            struct handshake_status *existing = bpf_map_lookup_elem(&pending_handshakes_v6, &key);
            if (existing) {
                existing->synack_sent = 1;
                existing->synack_time = bpf_ktime_get_ns();
            }
        }
    }
    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
