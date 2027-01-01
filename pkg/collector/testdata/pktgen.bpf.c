//go:build ignore

// Test-only packet source for scrub_regress_e2e_test.go. BPF_PROG_TEST_RUN
// repeats one frame, which would measure a single flow from a warm cache and
// expire its TTL. This program gives each repetition a fresh source and TTL and
// tail-calls the program under test, so any build of xdp_scrub can be measured
// unmodified.
//
// xdp_scrub answers a challenged SYN in the frame it received, so with syn_len
// each repetition also turns the frame back into a SYN of that size.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

volatile const __u32 src_base = 0; // host byte order
volatile const __u32 src_mask = 0; // random source bits; 0 keeps the frame's source
volatile const __u32 dst_base = 0;
volatile const __u32 dst_mask = 0;
volatile const __u32 port_mask = 0; // random destination port bits, for frames without IP options
volatile const __u32 random_tcp = 0; // 1: random source port and sequence numbers
volatile const __u32 syn_len = 0; // size of the SYN frame to restore; 0: not a SYN
volatile const __u32 no_call = 0; // 1: drop here, to measure this program alone

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} target SEC(".maps");

SEC("xdp")
int pktgen(struct xdp_md *ctx) {
    if (syn_len) {
        int missing = syn_len - (ctx->data_end - ctx->data);
        if (missing && bpf_xdp_adjust_tail(ctx, missing))
            return XDP_ABORTED;
    }
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct iphdr *ip = data + sizeof(struct ethhdr);
    if ((void *)(ip + 1) > data_end)
        return XDP_ABORTED;
    ip->ttl = 64;
    if (syn_len) {
        struct tcphdr *tcp = (void *)(ip + 1);
        if ((void *)(tcp + 1) > data_end)
            return XDP_ABORTED;
        ip->tot_len = bpf_htons(syn_len - sizeof(struct ethhdr));
        tcp->source = bpf_get_prandom_u32();
        tcp->dest = bpf_htons(80);
        tcp->seq = bpf_get_prandom_u32();
        tcp->ack_seq = 0;
        ((__u8 *)tcp)[12] = ((syn_len - sizeof(struct ethhdr) - sizeof(*ip)) / 4) << 4;
        ((__u8 *)tcp)[13] = 0x02;
    }
    if (src_mask)
        ip->saddr = bpf_htonl(src_base | (bpf_get_prandom_u32() & src_mask));
    if (dst_mask || syn_len) // a reply leaves the previous source here
        ip->daddr = bpf_htonl(dst_base | (bpf_get_prandom_u32() & dst_mask));
    __be16 *dport = (void *)(ip + 1) + 2;
    if (port_mask && (void *)(dport + 1) <= data_end)
        *dport = bpf_htons(bpf_get_prandom_u32() & port_mask);
    if (random_tcp) {
        struct tcphdr *tcp = (void *)(ip + 1);
        if ((void *)(tcp + 1) > data_end)
            return XDP_ABORTED;
        tcp->source = bpf_get_prandom_u32();
        tcp->seq = bpf_get_prandom_u32();
        tcp->ack_seq = bpf_get_prandom_u32();
    }
    if (no_call)
        return XDP_DROP;
    bpf_tail_call(ctx, &target, 0);
    return XDP_ABORTED;
}

char _license[] SEC("license") = "GPL";
