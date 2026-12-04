// SPDX-License-Identifier: Apache-2.0
// Adarga ingress XDP eBPF program:
//   - Per-CPU port/protocol/TCP-flag counters (zero lock contention)
//   - Bounded kernel LRU top-talkers map (anti-OOM under spoofed floods)
//   - Dynamic signature drop filters with CLOCK_MONOTONIC expiry (fail-open)
//   - Adaptively sampled, rate-capped BPF ring buffer probes to userspace

#include "adarga_common.h"

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, ADARGA_MAX_PORT_COUNTERS);
	__type(key, struct port_key);
	__type(value, struct port_stats);
} port_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, ADARGA_MAX_TALKERS);
	__type(key, struct talker_key);
	__type(value, struct talker_stats);
} top_talkers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, ADARGA_MAX_XDP_FILTERS);
	__type(key, __u32);
	__type(value, struct xdp_filter_rule);
} xdp_filters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct sample_cfg);
} sample_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct sample_rate_state);
} sample_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} sample_ringbuf SEC(".maps");

// Force emitting BTF for struct sample_event so bpf2go generates matching Go ABI types.
const struct sample_event *unused_sample_event __attribute__((unused));

// Match a single bounded offset+value+mask clause against L4 payload.
static __always_inline int check_payload_clause(
	void *data,
	void *data_end,
	__u16 payload_off,
	const struct payload_match *m
) {
	if (m->length == 0) {
		return 1;
	}
	if (m->length > ADARGA_MATCH_MAX_LEN || m->offset > ADARGA_MATCH_MAX_OFFSET) {
		return 0;
	}
	if (payload_off == 0 || payload_off > ADARGA_MAX_PAYLOAD_OFF) {
		return 0;
	}

	__u32 base = (__u32)payload_off + (__u32)m->offset;
	for (__u32 i = 0; i < ADARGA_MATCH_MAX_LEN; i++) {
		if (i >= m->length) {
			break;
		}
		__u32 off = (base + i) & 0x1FF;
		__u8 *ptr = (void *)data + off;
		asm volatile("" : "+r"(ptr));
		if ((void *)(ptr + 1) > data_end) {
			return 0;
		}
		if ((*ptr & m->mask[i]) != (m->value[i] & m->mask[i])) {
			return 0;
		}
	}
	return 1;
}

// Non-static global BPF subprograms are verified independently on Linux >= 5.6,
// keeping total verifier instruction count tiny (~2k instead of multiplicative).
__noinline int match_xdp_filters(
	struct xdp_md *ctx,
	struct parsed_pkt *pkt,
	__u64 now_ns
) {
	if (!ctx || !pkt) {
		return 0;
	}
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	for (__u32 idx = 0; idx < ADARGA_MAX_XDP_FILTERS; idx++) {
		__u32 key = idx;
		struct xdp_filter_rule *rule = bpf_map_lookup_elem(&xdp_filters, &key);
		if (!rule || !rule->active) {
			continue;
		}
		// Monotonic kernel fail-open expiry: ignore expired filters immediately.
		if (rule->expires_mono_ns == 0 || now_ns > rule->expires_mono_ns) {
			continue;
		}
		if (rule->proto != 0 && rule->proto != pkt->proto) {
			continue;
		}
		if (rule->dst_port != 0 && rule->dst_port != pkt->dst_port) {
			continue;
		}
		if (rule->min_len != 0 && pkt->pkt_len < rule->min_len) {
			continue;
		}
		if (rule->max_len != 0 && pkt->pkt_len > rule->max_len) {
			continue;
		}
		if (rule->ttl != 0 && pkt->ttl != rule->ttl) {
			continue;
		}
		if (rule->src_port_min != 0 && pkt->src_port < rule->src_port_min) {
			continue;
		}
		if (rule->src_port_max != 0 && pkt->src_port > rule->src_port_max) {
			continue;
		}

		if (rule->match_count >= 1) {
			if (!check_payload_clause(data, data_end, pkt->l4_payload_off, &rule->matches[0])) {
				continue;
			}
		}
		if (rule->match_count >= 2) {
			if (!check_payload_clause(data, data_end, pkt->l4_payload_off, &rule->matches[1])) {
				continue;
			}
		}
		return 1;
	}
	return 0;
}

__noinline int maybe_emit_sample(
	struct xdp_md *ctx,
	struct parsed_pkt *pkt,
	__u64 now_ns
) {
	if (!ctx || !pkt) {
		return 0;
	}
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	__u32 zero = 0;
	struct sample_cfg *cfg = bpf_map_lookup_elem(&sample_config, &zero);
	if (!cfg || cfg->sample_every == 0 || cfg->max_per_sec == 0) {
		return 0;
	}

	struct sample_rate_state *st = bpf_map_lookup_elem(&sample_state, &zero);
	if (!st) {
		return 0;
	}

	__u64 sec = now_ns / 1000000000ULL;
	if (st->window_sec != sec) {
		st->window_sec = sec;
		st->emitted = 0;
	}
	st->seen++;
	if ((st->seen % cfg->sample_every) != 0) {
		return 0;
	}
	if (st->emitted >= cfg->max_per_sec) {
		return 0;
	}

	struct sample_event *ev = bpf_ringbuf_reserve(&sample_ringbuf, sizeof(*ev), 0);
	if (!ev) {
		return 0;
	}
	st->emitted++;

	ev->mono_ns = now_ns;
	__builtin_memcpy(ev->src_ip, pkt->src_ip, 16);
	__builtin_memcpy(ev->dst_ip, pkt->dst_ip, 16);
	ev->src_port = pkt->src_port;
	ev->dst_port = pkt->dst_port;
	ev->pkt_len = pkt->pkt_len;
	ev->ip_ver = pkt->ip_ver;
	ev->proto = pkt->proto;
	ev->direction = ADARGA_DIR_INGRESS;
	ev->ttl = pkt->ttl;
	ev->tcp_flags = pkt->tcp_flags;
	ev->payload_len = 0;

	if (pkt->l4_payload_off > 0 && pkt->l4_payload_off <= ADARGA_MAX_PAYLOAD_OFF) {
		__u8 copied = 0;
		__u32 base = (__u32)pkt->l4_payload_off;
		for (__u32 i = 0; i < ADARGA_SAMPLE_PAYLOAD; i++) {
			__u32 off = (base + i) & 0xFF;
			__u8 *ptr = (void *)data + off;
			asm volatile("" : "+r"(ptr));
			if ((void *)(ptr + 1) > data_end) {
				break;
			}
			ev->payload[i] = *ptr;
			copied++;
		}
		ev->payload_len = copied;
	}

	bpf_ringbuf_submit(ev, 0);
	return 1;
}

SEC("xdp")
int adarga_xdp_ingress(struct xdp_md *ctx) {
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	struct parsed_pkt pkt;
	if (parse_packet(data, data_end, &pkt) < 0) {
		return XDP_PASS;
	}

	__u64 now_ns = bpf_ktime_get_ns();
	int drop = match_xdp_filters(ctx, &pkt, now_ns);

	// 1. Update per-CPU port/protocol counters.
	struct port_key pk = {
		.dst_port = pkt.dst_port,
		.proto = pkt.proto,
		.direction = ADARGA_DIR_INGRESS,
	};
	struct port_stats *ps = bpf_map_lookup_elem(&port_counters, &pk);
	if (!ps) {
		struct port_stats init = {};
		bpf_map_update_elem(&port_counters, &pk, &init, BPF_NOEXIST);
		ps = bpf_map_lookup_elem(&port_counters, &pk);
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
		if (drop) {
			ps->dropped += 1;
		}
	}

	// 2. Update bounded kernel LRU top-talkers map.
	struct talker_key tk = {};
	__builtin_memcpy(tk.ip, pkt.src_ip, 16);
	tk.dst_port = pkt.dst_port;
	tk.proto = pkt.proto;
	tk.direction = ADARGA_DIR_INGRESS;
	tk.ip_ver = pkt.ip_ver;

	struct talker_stats *ts = bpf_map_lookup_elem(&top_talkers, &tk);
	if (!ts) {
		struct talker_stats tinit = {
			.packets = 1,
			.bytes = pkt.pkt_len,
			.syn_packets = ((pkt.tcp_flags & 0x02) && !(pkt.tcp_flags & 0x10)) ? 1 : 0,
		};
		bpf_map_update_elem(&top_talkers, &tk, &tinit, BPF_ANY);
	} else {
		__sync_fetch_and_add(&ts->packets, 1);
		__sync_fetch_and_add(&ts->bytes, pkt.pkt_len);
		if ((pkt.tcp_flags & 0x02) && !(pkt.tcp_flags & 0x10)) {
			__sync_fetch_and_add(&ts->syn_packets, 1);
		}
	}

	// 3. Emit rate-capped adaptive sample to userspace ringbuf.
	maybe_emit_sample(ctx, &pkt, now_ns);

	return drop ? XDP_DROP : XDP_PASS;
}

char _license[] SEC("license") = "Dual BSD/GPL";
