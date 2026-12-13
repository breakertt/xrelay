// SPDX-License-Identifier: GPL-2.0-only
// Only admitted UDP tuples enter the forwarding path. Control stays in userspace.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#define SEC(n) __attribute__((section(n), used))
#define __uint(n,v) int (*n)[v]
#define __type(n,v) v *n
#define INLINE __attribute__((always_inline)) inline
static void *(*lookup)(void *, const void *) = (void *)BPF_FUNC_map_lookup_elem;
static __u64 (*ktime)(void) = (void *)BPF_FUNC_ktime_get_ns;
static long (*fib_lookup)(void *, struct bpf_fib_lookup *, int, int) = (void *)BPF_FUNC_fib_lookup;
static long (*redirect)(__u32, __u64) = (void *)BPF_FUNC_redirect;
static long (*csum_diff)(__be32 *, __u32, __be32 *, __u32, __wsum) = (void *)BPF_FUNC_csum_diff;
struct listener { __u32 family; __u8 ip[16]; __be16 port; __u16 reserved; };
struct tuple { __u32 family; __u8 src[16], dst[16]; __u16 sport, dport; __u32 ingress_ifindex; };
struct binding { __u64 expires; __u8 src[16], dst[16]; __u16 sport, dport; __u32 egress_ifindex; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, struct tuple); __type(value, struct binding); } flows SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 128); __type(key, struct listener); __type(value, __u32); } listeners SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } gate SEC(".maps");
// packets, bytes (one ingress and one egress), denied, route failures
struct counts { __u64 packets, bytes, denied, route_errors; };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct counts); } stats SEC(".maps");
static INLINE __u16 fold(__u64 sum) { sum = (sum & 0xffffffff) + (sum >> 32); sum = (sum & 0xffff) + (sum >> 16); sum = (sum & 0xffff) + (sum >> 16); return ~sum; }
SEC("xdp.frags") int xrelay(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end) return XDP_PASS;
    struct tuple key = {};
    struct iphdr *ip = data + sizeof(*eth);
    struct ipv6hdr *ip6 = (void *)ip;
    struct udphdr *udp;
    __u16 length;
    if (eth->h_proto == __builtin_bswap16(ETH_P_IP)) {
        if ((void *)(ip + 1) > end || ip->version != 4) return XDP_PASS;
        if (ip->protocol != 17) return XDP_PASS;
        key.family = 2;
        __builtin_memcpy(key.src, &ip->saddr, 4); __builtin_memcpy(key.dst, &ip->daddr, 4);
        // No fragmented datagram can establish a forwarding mapping.
        if (ip->ihl != 5 || (ip->frag_off & __builtin_bswap16(0x3fff))) return XDP_PASS;
        udp = (void *)(ip + 1); length = __builtin_bswap16(ip->tot_len);
        if (length < 28) return XDP_PASS;
    } else if (eth->h_proto == __builtin_bswap16(ETH_P_IPV6)) {
        if ((void *)(ip6 + 1) > end || ip6->version != 6 || ip6->nexthdr != 17) return XDP_PASS;
        key.family = 10;
        __builtin_memcpy(key.src, &ip6->saddr, 16); __builtin_memcpy(key.dst, &ip6->daddr, 16);
        udp = (void *)(ip6 + 1); length = __builtin_bswap16(ip6->payload_len);
        if (length < 8) return XDP_PASS;
    } else return XDP_PASS;
    if ((void *)(udp + 1) > end) return XDP_DROP;
    key.sport = udp->source; key.dport = udp->dest;
    struct listener addr = {.family = key.family, .port = key.dport};
    __builtin_memcpy(addr.ip, key.dst, 16);
    int local = lookup(&listeners, &addr) != 0;
    if (local) {
        if (__builtin_bswap16(udp->len) > 1460) return XDP_DROP;
        __u8 *p = (void *)(udp + 1);
        if (p + 8 <= (__u8 *)end && p[0]==0 && p[1]=='X' && p[2]=='R' && p[3]=='L' && p[4]=='Y' && p[5]==1 && p[6]==0 && p[7]==0) return XDP_PASS;
        key.ingress_ifindex = ctx->ingress_ifindex;
    }
    // Forward keys own an ingress interface. Reverse keys own a unique NAT socket.
    struct binding *b = lookup(&flows, &key);
    if (!b) return local ? XDP_DROP : XDP_PASS;
    if (__builtin_bswap16(udp->len) > 1460) return XDP_DROP;
    // Forwarded payloads fit the linear head. Unrelated multi-buffer frames pass above.
    if ((__u64)(end - data) < (key.family == 2 ? 14 : 54) + (__u64)length) return XDP_DROP;
    __u32 zero = 0;
    struct counts *s = lookup(&stats, &zero);
    __u64 *until = lookup(&gate, &zero), now = ktime();
    if (!until || now >= *until || now >= b->expires) {
        if (s) __sync_fetch_and_add(&s->denied, 1);
        return XDP_DROP;
    }
    if (__builtin_bswap16(udp->len) != (key.family == 2 ? length - 20 : length)) return XDP_DROP;
    if (key.family == 10 && !udp->check) return XDP_DROP;
    struct bpf_fib_lookup fib = {};
    fib.family = key.family; fib.l4_protocol = 17; fib.sport = b->sport; fib.dport = b->dport;
    fib.ifindex = b->egress_ifindex ? b->egress_ifindex : ctx->ingress_ifindex;
    fib.tot_len = key.family == 2 ? length : length + 40;
    if (key.family == 2) {
        if (ip->ttl <= 1) return XDP_DROP;
        __builtin_memcpy(&fib.ipv4_src, b->src, 4); __builtin_memcpy(&fib.ipv4_dst, b->dst, 4);
        fib.tos = ip->tos;
    } else {
        if (ip6->hop_limit <= 1) return XDP_DROP;
        __builtin_memcpy(fib.ipv6_src, b->src, 16); __builtin_memcpy(fib.ipv6_dst, b->dst, 16);
    }
    // Return traffic must use the authenticated client interface, including its neighbour table.
    __u32 flags = b->egress_ifindex ? BPF_FIB_LOOKUP_OUTPUT : 0;
    if (fib_lookup(ctx, &fib, sizeof(fib), flags) != BPF_FIB_LKUP_RET_SUCCESS ||
        (b->egress_ifindex && fib.ifindex != b->egress_ifindex)) {
        if (s) __sync_fetch_and_add(&s->route_errors, 1);
        return XDP_DROP;
    }
    __u32 oldports = 0, newports = 0;
    __builtin_memcpy(&oldports, &udp->source, 4);
    __builtin_memcpy(&newports, &b->sport, 4);
    if (udp->check) {
        __u64 sum = (~udp->check) & 0xffff;
        sum = csum_diff((void *)key.src, 32, (void *)b->src, 32, sum);
        sum = csum_diff(&oldports, 4, &newports, 4, sum);
        udp->check = fold(sum);
        if (!udp->check) udp->check = 0xffff;
    }
    udp->source = b->sport; udp->dest = b->dport;
    if (key.family == 2) {
        __builtin_memcpy(&ip->saddr, b->src, 4); __builtin_memcpy(&ip->daddr, b->dst, 4);
        ip->ttl--; ip->check = 0;
        ip->check = fold(csum_diff(0, 0, (void *)ip, 20, 0));
    } else {
        if ((void *)(ip6 + 1) > end) return XDP_DROP;
        __builtin_memcpy(&ip6->saddr, b->src, 16); __builtin_memcpy(&ip6->daddr, b->dst, 16); ip6->hop_limit--;
    }
    __builtin_memcpy(eth->h_dest, fib.dmac, 6); __builtin_memcpy(eth->h_source, fib.smac, 6);
    if (s) { __sync_fetch_and_add(&s->packets, 1); __sync_fetch_and_add(&s->bytes, 2 * (ctx->data_end - ctx->data)); }
    return redirect(fib.ifindex, 0);
}
char xrelay_license[] SEC("license") = "GPL";
