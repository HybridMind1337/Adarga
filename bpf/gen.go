// Package bpf holds Adarga's XDP ingress and TC egress eBPF C programs and their
// committed bpf2go Go wrappers and compiled ELF objects (generated via `make bpf`
// and verified in CI via `make bpf-check` so normal Go builds require no clang).
package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -cc clang -cflags "-O2 -g -Wall -Werror -I/usr/include -I./c" -type port_key -type port_stats -type talker_key -type talker_stats -type payload_match -type xdp_filter_rule -type sample_cfg -type sample_event AdargaXDP c/adarga_xdp.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -cc clang -cflags "-O2 -g -Wall -Werror -I/usr/include -I./c" -type port_key -type port_stats -type talker_key -type talker_stats AdargaTC c/adarga_tc_egress.c
