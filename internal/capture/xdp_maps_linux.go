//go:build linux

package capture

import (
	"context"
	"fmt"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/hybridmind1337/adarga/bpf"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func attachXDPOnce(ifaceIdx int, prog *ebpf.Program, forceGeneric bool) (link.Link, Mode, error) {
	if !forceGeneric {
		if l, err := link.AttachXDP(link.XDPOptions{
			Program:   prog,
			Interface: ifaceIdx,
			Flags:     link.XDPDriverMode,
		}); err == nil {
			return l, ModeXDPNative, nil
		}
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: ifaceIdx,
		Flags:     link.XDPGenericMode,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("attach XDP generic on ifindex %d: %w", ifaceIdx, err)
	}
	return l, ModeXDPGeneric, nil
}

// Counters reads and sums per-CPU ingress XDP counters plus TC egress counters.
func (s *XDPSource) Counters(_ context.Context) ([]PortCounters, error) {
	var (
		key  bpf.AdargaXDPPortKey
		vals []bpf.AdargaXDPPortStats
		out  []PortCounters
	)

	iter := s.objs.PortCounters.Iterate()
	for iter.Next(&key, &vals) {
		pc := PortCounters{
			DstPort:   key.DstPort,
			Transport: ipProtoToTransport(key.Proto),
			Direction: protocol.DirectionIngress,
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
		return nil, fmt.Errorf("iterate XDP port counters: %w", err)
	}

	if s.egress != nil {
		eg, err := s.egress.Counters()
		if err != nil {
			return nil, err
		}
		out = append(out, eg...)
	}

	return out, nil
}

// TopTalkers reads bounded kernel LRU talkers from XDP ingress and TC egress
// and returns the top limit entries sorted descending by packet count.
func (s *XDPSource) TopTalkers(_ context.Context, limit int) ([]TalkerStats, error) {
	var (
		key bpf.AdargaXDPTalkerKey
		val bpf.AdargaXDPTalkerStats
		out []TalkerStats
	)

	iter := s.objs.TopTalkers.Iterate()
	for iter.Next(&key, &val) {
		addr, ok := rawIPToAddr(key.Ip, key.IpVer)
		if !ok {
			continue
		}
		out = append(out, TalkerStats{
			SrcIP:      addr,
			DstPort:    key.DstPort,
			Transport:  ipProtoToTransport(key.Proto),
			Direction:  protocol.DirectionIngress,
			Packets:    val.Packets,
			Bytes:      val.Bytes,
			SYNPackets: val.SynPackets,
		})
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("iterate XDP top talkers: %w", err)
	}

	if s.egress != nil {
		eg, err := s.egress.TopTalkers()
		if err != nil {
			return nil, err
		}
		out = append(out, eg...)
	}

	slices.SortFunc(out, func(a, b TalkerStats) int {
		if a.Packets != b.Packets {
			if a.Packets > b.Packets {
				return -1
			}
			return 1
		}
		return a.SrcIP.Compare(b.SrcIP)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ApplyXDPFilter installs or updates a kernel XDP drop signature with an
// explicit CLOCK_MONOTONIC deadline so it expires fail-open inside the kernel.
func (s *XDPSource) ApplyXDPFilter(_ context.Context, filter XDPFilter) error {
	if err := ValidateXDPFilter(filter); err != nil {
		return err
	}

	nowMono, err := s.clk.MonotonicNS()
	if err != nil {
		return fmt.Errorf("read monotonic clock: %w", err)
	}
	deadline := filter.ExpiresMonoNS
	if deadline == 0 {
		deadline, err = clock.MonotonicDeadlineNS(nowMono, filter.Duration)
		if err != nil {
			return fmt.Errorf("compute monotonic XDP filter deadline: %w", err)
		}
	}

	rule := bpf.AdargaXDPXdpFilterRule{
		ExpiresMonoNs: deadline,
		DstPort:       filter.DstPort,
		MinLen:        filter.MinLen,
		MaxLen:        filter.MaxLen,
		SrcPortMin:    filter.SrcPortMin,
		SrcPortMax:    filter.SrcPortMax,
		Proto:         transportToIPProto(filter.Transport),
		Ttl:           filter.TTL,
		MatchCount:    filter.MatchCount,
		Active:        1,
	}
	for i := range int(filter.MatchCount) {
		rule.Matches[i] = bpf.AdargaXDPPayloadMatch{
			Offset: filter.Matches[i].Offset,
			Length: filter.Matches[i].Length,
			Value:  filter.Matches[i].Value,
			Mask:   filter.Matches[i].Mask,
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	slot, ok := s.allocFilterSlotLocked(filter.ID, nowMono)
	if !ok {
		return ErrNoAvailableSlot
	}
	if err := s.objs.XdpFilters.Put(slot, rule); err != nil {
		return fmt.Errorf("put XDP filter %q in slot %d: %w", filter.ID, slot, err)
	}
	s.filterSlots[filter.ID] = slot
	s.slotExpiry[slot] = deadline
	return nil
}

// RemoveXDPFilter deactivates a previously installed XDP filter slot.
func (s *XDPSource) RemoveXDPFilter(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	slot, exists := s.filterSlots[id]
	if !exists {
		return nil
	}
	var zeroRule bpf.AdargaXDPXdpFilterRule
	if err := s.objs.XdpFilters.Put(slot, zeroRule); err != nil {
		return fmt.Errorf("clear XDP filter %q slot %d: %w", id, slot, err)
	}
	delete(s.filterSlots, id)
	s.slotExpiry[slot] = 0
	return nil
}

func (s *XDPSource) allocFilterSlotLocked(id string, nowMono uint64) (uint32, bool) {
	if slot, exists := s.filterSlots[id]; exists {
		return slot, true
	}

	// Reclaim expired slots first.
	for existingID, slot := range s.filterSlots {
		if s.slotExpiry[slot] > 0 && nowMono > s.slotExpiry[slot] {
			delete(s.filterSlots, existingID)
			s.slotExpiry[slot] = 0
		}
	}

	used := make([]bool, MaxXDPFilters)
	for _, slot := range s.filterSlots {
		used[slot] = true
	}
	for i := range uint32(MaxXDPFilters) {
		if !used[i] {
			return i, true
		}
	}
	return 0, false
}
