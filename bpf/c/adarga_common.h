// SPDX-License-Identifier: Apache-2.0
// Shared kernel/userspace ABI structs and bounded packet parsing helpers for
// Adarga's XDP ingress and TC egress eBPF programs.

#ifndef ADARGA_COMMON_H
#define ADARGA_COMMON_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define ADARGA_DIR_INGRESS 1
#define ADARGA_DIR_EGRESS  2

#define ADARGA_MAX_PORT_COUNTERS 4096
#define ADARGA_MAX_TALKERS       65536
#define ADARGA_MAX_XDP_FILTERS   16
#define ADARGA_SAMPLE_PAYLOAD    64
#define ADARGA_MATCH_MAX_LEN     16
#define ADARGA_MATCH_MAX_OFFSET  128
#define ADARGA_MAX_PAYLOAD_OFF   160
#define ADARGA_MAX_MATCH_CLAUSES 2

// VLAN header for single 802.1Q / 802.1ad tag skipping.
struct adarga_vlan_hdr {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

struct port_key {
	__u16 dst_port;
	__u8  proto;
	__u8  direction;
};

struct port_stats {
	__u64 packets;
	__u64 bytes;
	__u64 syn_packets;
	__u64 ack_packets;
	__u64 rst_packets;
	__u64 dropped;
};

struct talker_key {
	__u8  ip[16];     // IPv4 stored in first 4 bytes (ip_ver == 4), IPv6 in all 16 bytes
	__u16 dst_port;
	__u8  proto;
	__u8  direction;
	__u8  ip_ver;     // 4 or 6
	__u8  pad[3];
};

struct talker_stats {
	__u64 packets;
	__u64 bytes;
	__u64 syn_packets;
};

struct payload_match {
	__u16 offset;
	__u8  length;
	__u8  pad;
	__u8  value[ADARGA_MATCH_MAX_LEN];
	__u8  mask[ADARGA_MATCH_MAX_LEN];
};

struct xdp_filter_rule {
	__u64 expires_mono_ns; // CLOCK_MONOTONIC deadline (bpf_ktime_get_ns)
	__u16 dst_port;        // 0 = wildcard
	__u16 min_len;         // 0 = wildcard
	__u16 max_len;         // 0 = wildcard
	__u16 src_port_min;    // 0 = wildcard
	__u16 src_port_max;    // 0 = wildcard
	__u8  proto;           // 0 = wildcard
	__u8  ttl;             // 0 = wildcard
	__u8  match_count;     // 0..2
	__u8  active;          // 1 = enabled
	__u8  pad[2];
	struct payload_match matches[ADARGA_MAX_MATCH_CLAUSES];
};

struct sample_cfg {
	__u32 sample_every; // Emit 1 of every N packets (>= 1); 0 disables sampling
	__u32 max_per_sec;  // Hard kernel-side cap on samples emitted per second
};

struct sample_rate_state {
	__u64 window_sec;
	__u32 emitted;
	__u32 seen;
};

struct sample_event {
	__u64 mono_ns;
	__u8  src_ip[16];
	__u8  dst_ip[16];
	__u16 src_port;
	__u16 dst_port;
	__u16 pkt_len;
	__u8  ip_ver;
	__u8  proto;
	__u8  direction;
	__u8  ttl;
	__u8  tcp_flags;
	__u8  payload_len;
	__u8  payload[ADARGA_SAMPLE_PAYLOAD];
};

struct parsed_pkt {
	__u8  src_ip[16];
	__u8  dst_ip[16];
	__u16 src_port;
	__u16 dst_port;
	__u16 pkt_len;
	__u16 l4_payload_off;
	__u8  ip_ver;
	__u8  proto;
	__u8  ttl;
	__u8  tcp_flags;
};

static __always_inline int parse_packet(void *data, void *data_end, struct parsed_pkt *out) {
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		return -1;
	}

	__u16 eth_proto = bpf_ntohs(eth->h_proto);
	void *nh = (void *)(eth + 1);

	// Skip up to 2 VLAN tags (802.1Q / 802.1ad).
	#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD) {
			struct adarga_vlan_hdr *vh = nh;
			if ((void *)(vh + 1) > data_end) {
				return -1;
			}
			eth_proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
			nh = (void *)(vh + 1);
		}
	}

	__builtin_memset(out, 0, sizeof(*out));
	long total = (long)data_end - (long)data;
	if (total < 0 || total > 65535) {
		out->pkt_len = 65535;
	} else {
		out->pkt_len = (__u16)total;
	}

	void *l4 = 0;
	if (eth_proto == ETH_P_IP) {
		struct iphdr *iph = nh;
		if ((void *)(iph + 1) > data_end) {
			return -1;
		}
		__u32 ihl = (__u32)iph->ihl * 4;
		if (ihl < sizeof(*iph)) {
			return -1;
		}
		if ((void *)iph + ihl > data_end) {
			return -1;
		}
		out->ip_ver = 4;
		out->proto = iph->protocol;
		out->ttl = iph->ttl;
		__builtin_memcpy(out->src_ip, &iph->saddr, 4);
		__builtin_memcpy(out->dst_ip, &iph->daddr, 4);
		l4 = (void *)iph + ihl;
	} else if (eth_proto == ETH_P_IPV6) {
		struct ipv6hdr *ip6 = nh;
		if ((void *)(ip6 + 1) > data_end) {
			return -1;
		}
		out->ip_ver = 6;
		out->proto = ip6->nexthdr;
		out->ttl = ip6->hop_limit;
		__builtin_memcpy(out->src_ip, &ip6->saddr, 16);
		__builtin_memcpy(out->dst_ip, &ip6->daddr, 16);
		l4 = (void *)(ip6 + 1);
	} else {
		return -1;
	}

	if (out->proto == IPPROTO_TCP) {
		struct tcphdr *tcph = l4;
		if ((void *)(tcph + 1) > data_end) {
			return 0;
		}
		out->src_port = bpf_ntohs(tcph->source);
		out->dst_port = bpf_ntohs(tcph->dest);
		__u8 flags = 0;
		if (tcph->fin) flags |= 0x01;
		if (tcph->syn) flags |= 0x02;
		if (tcph->rst) flags |= 0x04;
		if (tcph->psh) flags |= 0x08;
		if (tcph->ack) flags |= 0x10;
		if (tcph->urg) flags |= 0x20;
		out->tcp_flags = flags;

		__u32 doff = (__u32)tcph->doff * 4;
		if (doff >= sizeof(*tcph) && (void *)tcph + doff <= data_end) {
			out->l4_payload_off = (__u16)((long)((void *)tcph + doff) - (long)data);
		}
	} else if (out->proto == IPPROTO_UDP) {
		struct udphdr *udph = l4;
		if ((void *)(udph + 1) > data_end) {
			return 0;
		}
		out->src_port = bpf_ntohs(udph->source);
		out->dst_port = bpf_ntohs(udph->dest);
		out->l4_payload_off = (__u16)((long)(void *)(udph + 1) - (long)data);
	}

	return 0;
}

#endif // ADARGA_COMMON_H
