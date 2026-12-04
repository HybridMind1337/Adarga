// SPDX-License-Identifier: Apache-2.0
// Adarga TC egress eBPF program (attached via TCX on kernels >= 6.6 or clsact
// qdisc on older kernels). Counts outbound traffic only — NEVER drops packets
// (outbound blocking remains strictly in nftables/iptables).

#include <linux/pkt_cls.h>
#include "adarga_common.h"

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, ADARGA_MAX_PORT_COUNTERS);
	__type(key, struct port_key);
	__type(value, struct port_stats);
} egress_port_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, ADARGA_MAX_TALKERS);
	__type(key, struct talker_key);
	__type(value, struct talker_stats);
} egress_top_talkers SEC(".maps");

SEC("tc")
int adarga_tc_egress(struct __sk_buff *skb) {
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct parsed_pkt pkt;
	if (parse_packet(data, data_end, &pkt) < 0) {
		return TC_ACT_OK;
	}

	// 1. Update per-CPU outbound port/protocol counters.
	struct port_key pk = {
		.dst_port = pkt.dst_port,
		.proto = pkt.proto,
		.direction = ADARGA_DIR_EGRESS,
	};
	struct port_stats *ps = bpf_map_lookup_elem(&egress_port_counters, &pk);
	if (!ps) {
		struct port_stats init = {};
		bpf_map_update_elem(&egress_port_counters, &pk, &init, BPF_NOEXIST);
		ps = bpf_map_lookup_elem(&egress_port_counters, &pk);
	}
	if (ps) {
		ps->packets += 1;
		ps->bytes += pkt.pkt_len;
		if ((pkt.tcp_flags & 0x02) && !(pkt.tcp_flags & 0x10)) {
			ps->syn_packets += 1;
		}
		if (pkt.tcp_flags & 0x10) {
			ps->ack_packets += 1;
		}
		if (pkt.tcp_flags & 0x04) {
			ps->rst_packets += 1;
		}
	}

	// 2. Track outbound destinations in bounded LRU (detects outbound floods / C2 / spam).
	struct talker_key tk = {};
	__builtin_memcpy(tk.ip, pkt.dst_ip, 16);
	tk.dst_port = pkt.dst_port;
	tk.proto = pkt.proto;
	tk.direction = ADARGA_DIR_EGRESS;
	tk.ip_ver = pkt.ip_ver;

	struct talker_stats *ts = bpf_map_lookup_elem(&egress_top_talkers, &tk);
	if (!ts) {
		struct talker_stats tinit = {
			.packets = 1,
			.bytes = pkt.pkt_len,
			.syn_packets = ((pkt.tcp_flags & 0x02) && !(pkt.tcp_flags & 0x10)) ? 1 : 0,
		};
		bpf_map_update_elem(&egress_top_talkers, &tk, &tinit, BPF_ANY);
	} else {
		__sync_fetch_and_add(&ts->packets, 1);
		__sync_fetch_and_add(&ts->bytes, pkt.pkt_len);
		if ((pkt.tcp_flags & 0x02) && !(pkt.tcp_flags & 0x10)) {
			__sync_fetch_and_add(&ts->syn_packets, 1);
		}
	}

	return TC_ACT_OK;
}

char _license[] SEC("license") = "Dual BSD/GPL";
