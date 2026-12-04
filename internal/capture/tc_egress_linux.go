//go:build linux

package capture

import (
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/hybridmind1337/adarga/bpf"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	tcEgressFilterName = "adarga_tc_egress"
	clsactQdiscMajor   = 0xffff
)

type tcEgressAttachment struct {
	mode       EgressMode
	objs       bpf.AdargaTCObjects
	tcxLink    link.Link
	clsactFilt *netlink.BpfFilter
}

// attachTCEgress loads bpf/adarga_tc_egress.c and attaches it to ifaceIdx using
// TCX on Linux kernels >= 6.6, falling back to clsact qdisc + netlink BPF filter
// on older kernels. Never drops packets (outbound blocking stays in nftables/iptables).
func attachTCEgress(ifaceIdx int) (*tcEgressAttachment, error) {
	var objs bpf.AdargaTCObjects
	if err := bpf.LoadAdargaTCObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load TC egress eBPF objects: %w", err)
	}

	// 1. Prefer TCX (Linux >= 6.6).
	if tcx, err := link.AttachTCX(link.TCXOptions{
		Interface: ifaceIdx,
		Program:   objs.AdargaTcEgress,
		Attach:    ebpf.AttachTCXEgress,
	}); err == nil {
		return &tcEgressAttachment{
			mode:    EgressModeTCX,
			objs:    objs,
			tcxLink: tcx,
		}, nil
	}

	// 2. Fallback: clsact qdisc + BPF egress filter via netlink (< 6.6).
	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: ifaceIdx,
			Handle:    netlink.MakeHandle(clsactQdiscMajor, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	if err := netlink.QdiscReplace(qdisc); err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("attach clsact qdisc on ifindex %d: %w", ifaceIdx, err)
	}

	filt := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: ifaceIdx,
			Parent:    netlink.HANDLE_MIN_EGRESS,
			Handle:    1,
			Protocol:  unix.ETH_P_ALL,
			Priority:  1,
		},
		Fd:           objs.AdargaTcEgress.FD(),
		Name:         tcEgressFilterName,
		DirectAction: true,
	}
	if err := netlink.FilterReplace(filt); err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("attach clsact egress filter on ifindex %d: %w", ifaceIdx, err)
	}

	return &tcEgressAttachment{
		mode:       EgressModeTCClsact,
		objs:       objs,
		clsactFilt: filt,
	}, nil
}

func (t *tcEgressAttachment) Counters() ([]PortCounters, error) {
	if t == nil {
		return nil, nil
	}
	var (
		key  bpf.AdargaTCPortKey
		vals []bpf.AdargaTCPortStats
		out  []PortCounters
	)
	iter := t.objs.EgressPortCounters.Iterate()
	for iter.Next(&key, &vals) {
		pc := PortCounters{
			DstPort:   key.DstPort,
			Transport: ipProtoToTransport(key.Proto),
			Direction: protocol.DirectionEgress,
		}
		for _, v := range vals {
			pc.Packets += v.Packets
			pc.Bytes += v.Bytes
			pc.SYNPackets += v.SynPackets
			pc.ACKPackets += v.AckPackets
			pc.RSTPackets += v.RstPackets
			pc.Dropped += v.Dropped
		}
		out = append(out, pc)
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("iterate TC egress port counters: %w", err)
	}
	return out, nil
}

func (t *tcEgressAttachment) TopTalkers() ([]TalkerStats, error) {
	if t == nil {
		return nil, nil
	}
	var (
		key bpf.AdargaTCTalkerKey
		val bpf.AdargaTCTalkerStats
		out []TalkerStats
	)
	iter := t.objs.EgressTopTalkers.Iterate()
	for iter.Next(&key, &val) {
		addr, ok := rawIPToAddr(key.Ip, key.IpVer)
		if !ok {
			continue
		}
		out = append(out, TalkerStats{
			SrcIP:      addr,
			DstPort:    key.DstPort,
			Transport:  ipProtoToTransport(key.Proto),
			Direction:  protocol.DirectionEgress,
			Packets:    val.Packets,
			Bytes:      val.Bytes,
			SYNPackets: val.SynPackets,
		})
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("iterate TC egress top talkers: %w", err)
	}
	return out, nil
}

func (t *tcEgressAttachment) Close() error {
	if t == nil {
		return nil
	}
	var firstErr error
	if t.tcxLink != nil {
		if err := t.tcxLink.Close(); err != nil {
			firstErr = err
		}
	}
	if t.clsactFilt != nil {
		if err := netlink.FilterDel(t.clsactFilt); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := t.objs.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func rawIPToAddr(raw [16]uint8, ver uint8) (netip.Addr, bool) {
	switch ver {
	case 4: //nolint:mnd // IPv4 version.
		return netip.AddrFrom4([4]byte(raw[:4])), true
	case 6: //nolint:mnd // IPv6 version.
		return netip.AddrFrom16(raw), true
	default:
		return netip.Addr{}, false
	}
}
