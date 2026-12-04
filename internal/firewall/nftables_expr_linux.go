//go:build linux

package firewall

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	nftTableName        = "adarga"
	nftChainPrerouting  = "adarga_prerouting"
	nftChainOutput      = "adarga_output"
	nftChainForwardOut  = "adarga_forward_out"
	nftChainSynProxyIn  = "adarga_synproxy_in"
	nftChainSynProxyFwd = "adarga_synproxy_fwd"
	nftSetAllowV4       = "adarga_allow_v4"
	nftSetAllowV6       = "adarga_allow_v6"
	nftSetDropInV4      = "adarga_drop_in_v4"
	nftSetDropInV6      = "adarga_drop_in_v6"
	nftSetDropOutV4     = "adarga_drop_out_v4"
	nftSetDropOutV6     = "adarga_drop_out_v6"
	nftUserDataPrefix   = "adarga:"
	nftIPv4SrcOff       = 12
	nftIPv4DstOff       = 16
	nftIPv6SrcOff       = 8
	nftIPv6DstOff       = 24
	nftIPv4Len          = 4
	nftIPv6Len          = 16
	nftTCPFlagsOff      = 13
	nftTCPFlagsMask     = 0x17 // FIN | SYN | RST | ACK
	nftTCPFlagSYN       = 0x02
	nftSynProxyMSS      = 1460
	nftSynProxyWScale   = 7
)

func (b *nftablesBackend) setupSetsAndBaseRulesLocked(conn *nftables.Conn) error {
	setSpecs := []struct {
		name       string
		keyType    nftables.SetDatatype
		hasTimeout bool
	}{
		{nftSetAllowV4, nftables.TypeIPAddr, false},
		{nftSetAllowV6, nftables.TypeIP6Addr, false},
		{nftSetDropInV4, nftables.TypeIPAddr, true},
		{nftSetDropInV6, nftables.TypeIP6Addr, true},
		{nftSetDropOutV4, nftables.TypeIPAddr, true},
		{nftSetDropOutV6, nftables.TypeIP6Addr, true},
	}

	for _, spec := range setSpecs {
		s := &nftables.Set{
			Table:      b.table,
			Name:       spec.name,
			KeyType:    spec.keyType,
			Interval:   true,
			AutoMerge:  true,
			HasTimeout: spec.hasTimeout,
		}
		if err := conn.AddSet(s, nil); err != nil {
			return fmt.Errorf("add nftables set %s: %w", spec.name, err)
		}
		b.sets[spec.name] = s
	}

	allowV4 := b.sets[nftSetAllowV4]
	allowV6 := b.sets[nftSetAllowV6]

	// 1. Ingress (raw prerouting, pre-DNAT): allow set FIRST, then drop set.
	addSetVerdictRule(conn, b.table, b.preroutingCh, allowV4, unix.NFPROTO_IPV4, nftIPv4SrcOff, nftIPv4Len, expr.VerdictAccept, "base:allow_in_v4")
	addSetVerdictRule(conn, b.table, b.preroutingCh, allowV6, unix.NFPROTO_IPV6, nftIPv6SrcOff, nftIPv6Len, expr.VerdictAccept, "base:allow_in_v6")
	addSetVerdictRule(conn, b.table, b.preroutingCh, b.sets[nftSetDropInV4], unix.NFPROTO_IPV4, nftIPv4SrcOff, nftIPv4Len, expr.VerdictDrop, "base:drop_in_v4")
	addSetVerdictRule(conn, b.table, b.preroutingCh, b.sets[nftSetDropInV6], unix.NFPROTO_IPV6, nftIPv6SrcOff, nftIPv6Len, expr.VerdictDrop, "base:drop_in_v6")

	// 2. Host + container egress (output & forward): allow dst set FIRST, then drop dst set.
	for _, ch := range []*nftables.Chain{b.outputCh, b.forwardOutCh} {
		addSetVerdictRule(conn, b.table, ch, allowV4, unix.NFPROTO_IPV4, nftIPv4DstOff, nftIPv4Len, expr.VerdictAccept, "base:allow_out_v4:"+ch.Name)
		addSetVerdictRule(conn, b.table, ch, allowV6, unix.NFPROTO_IPV6, nftIPv6DstOff, nftIPv6Len, expr.VerdictAccept, "base:allow_out_v6:"+ch.Name)
		addSetVerdictRule(conn, b.table, ch, b.sets[nftSetDropOutV4], unix.NFPROTO_IPV4, nftIPv4DstOff, nftIPv4Len, expr.VerdictDrop, "base:drop_out_v4:"+ch.Name)
		addSetVerdictRule(conn, b.table, ch, b.sets[nftSetDropOutV6], unix.NFPROTO_IPV6, nftIPv6DstOff, nftIPv6Len, expr.VerdictDrop, "base:drop_out_v6:"+ch.Name)
	}

	// 3. SynProxy chains (input for host, forward for containers): allow src set FIRST.
	for _, ch := range []*nftables.Chain{b.synproxyInCh, b.synproxyFwCh} {
		addSetVerdictRule(conn, b.table, ch, allowV4, unix.NFPROTO_IPV4, nftIPv4SrcOff, nftIPv4Len, expr.VerdictAccept, "base:allow_sp_v4:"+ch.Name)
		addSetVerdictRule(conn, b.table, ch, allowV6, unix.NFPROTO_IPV6, nftIPv6SrcOff, nftIPv6Len, expr.VerdictAccept, "base:allow_sp_v6:"+ch.Name)
	}

	return nil
}

func buildL4MatchExprs(tr protocol.Transport, dstPort uint16) []expr.Any {
	var exprs []expr.Any
	var protoNum byte
	switch tr {
	case protocol.TransportTCP:
		protoNum = protocol.IPProtoTCP
	case protocol.TransportUDP:
		protoNum = protocol.IPProtoUDP
	case protocol.TransportICMP:
		protoNum = protocol.IPProtoICMP
	case protocol.TransportAny:
		// Match any transport.
	}
	if protoNum != 0 {
		exprs = append(exprs,
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protoNum}},
		)
	}
	if dstPort > 0 && (tr == protocol.TransportTCP || tr == protocol.TransportUDP) {
		var portBytes [2]byte
		binary.BigEndian.PutUint16(portBytes[:], dstPort)
		exprs = append(exprs,
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: portBytes[:]},
		)
	}
	return exprs
}

func buildPrefixMatchExprs(pfx netip.Prefix, dir protocol.Direction) []expr.Any {
	if !pfx.IsValid() {
		return nil
	}
	pfx = pfx.Masked()
	isV4 := pfx.Addr().Is4()

	nfproto := byte(unix.NFPROTO_IPV6)
	ipLen := uint32(nftIPv6Len)
	ipOff := uint32(nftIPv6SrcOff)
	if isV4 {
		nfproto = unix.NFPROTO_IPV4
		ipLen = nftIPv4Len
		ipOff = nftIPv4SrcOff
		if dir == protocol.DirectionEgress {
			ipOff = nftIPv4DstOff
		}
	} else if dir == protocol.DirectionEgress {
		ipOff = nftIPv6DstOff
	}

	mask := prefixMaskBytes(pfx)
	exprs := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: ipOff, Len: ipLen},
	}
	if pfx.Bits() < pfx.Addr().BitLen() {
		exprs = append(exprs, &expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            ipLen,
			Mask:           mask,
			Xor:            make([]byte, ipLen),
		})
	}
	exprs = append(exprs, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: pfx.Addr().AsSlice()})
	return exprs
}

func prefixMaskBytes(pfx netip.Prefix) []byte {
	byteLen := pfx.Addr().BitLen() / bitsPerByte
	mask := make([]byte, byteLen)
	bits := pfx.Bits()
	for i := range bits {
		mask[i/bitsPerByte] |= 1 << uint(bitsPerByte-1-(i%bitsPerByte))
	}
	return mask
}

func buildSynNotrackExprs(dstPort uint16) []expr.Any {
	exprs := buildL4MatchExprs(protocol.TransportTCP, dstPort)
	return append(exprs,
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: nftTCPFlagsOff, Len: 1},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            1,
			Mask:           []byte{nftTCPFlagsMask},
			Xor:            []byte{0},
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nftTCPFlagSYN}},
		&expr.Notrack{},
	)
}

func buildSynProxyFilterExprs(dstPort uint16) (synproxyExprs, dropInvalidExprs []expr.Any) {
	base := buildL4MatchExprs(protocol.TransportTCP, dstPort)
	zero := binaryutil.NativeEndian.PutUint32(0)

	synproxyExprs = append(append([]expr.Any(nil), base...),
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4, //nolint:mnd // ct state bitmask is uint32.
			Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitINVALID | expr.CtStateBitUNTRACKED),
			Xor:            zero,
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: zero},
		&expr.SynProxy{
			Mss:            nftSynProxyMSS,
			Wscale:         nftSynProxyWScale,
			Timestamp:      true,
			SackPerm:       true,
			MssValueSet:    true,
			WscaleValueSet: true,
		},
	)

	dropInvalidExprs = append(append([]expr.Any(nil), base...),
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4, //nolint:mnd // ct state bitmask is uint32.
			Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitINVALID),
			Xor:            zero,
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: zero},
		&expr.Verdict{Kind: expr.VerdictDrop},
	)
	return synproxyExprs, dropInvalidExprs
}

// prefixIntervalElements encodes pfx as a half-open nftables interval [start, end)
// with an optional kernel-enforced timeout (fail-open).
func prefixIntervalElements(pfx netip.Prefix, ttl time.Duration) []nftables.SetElement {
	return rangesToSetElements([]addrRange{{
		start: pfx.Masked().Addr(),
		end:   lastAddrInPrefix(pfx),
	}}, ttl)
}

func rangesToSetElements(ranges []addrRange, ttl time.Duration) []nftables.SetElement {
	elems := make([]nftables.SetElement, 0, len(ranges)*2)
	for _, r := range ranges {
		elems = append(elems, nftables.SetElement{
			Key:     r.start.AsSlice(),
			Timeout: ttl,
		})
		if end := r.end.Next(); end.IsValid() {
			elems = append(elems, nftables.SetElement{
				Key:         end.AsSlice(),
				IntervalEnd: true,
			})
		}
	}
	return elems
}

func (b *nftablesBackend) applyDropLocked(conn *nftables.Conn, rule Rule) error {
	set := b.dropSetFor(rule)
	if set == nil {
		return fmt.Errorf("%w: no nftables set for prefix %s", ErrInvalidRule, rule.Prefix)
	}
	elems := prefixIntervalElements(rule.Prefix, rule.TTL)
	if err := conn.SetAddElements(set, elems); err != nil {
		return fmt.Errorf("add nftables drop element %s: %w", rule.Prefix, err)
	}
	return nil
}

func (b *nftablesBackend) applyRateLimitLocked(conn *nftables.Conn, rule Rule) {
	pfxExprs := buildPrefixMatchExprs(rule.Prefix, rule.Direction)
	l4Exprs := buildL4MatchExprs(rule.Transport, rule.DstPort)
	exprs := make([]expr.Any, 0, len(pfxExprs)+len(l4Exprs)+2)
	exprs = append(exprs, pfxExprs...)
	exprs = append(exprs, l4Exprs...)
	exprs = append(exprs,
		&expr.Limit{
			Type:  expr.LimitTypePkts,
			Rate:  uint64(rule.RatePPS),
			Unit:  expr.LimitTimeSecond,
			Burst: rule.Burst,
			Over:  true,
		},
		&expr.Verdict{Kind: expr.VerdictDrop},
	)
	for _, ch := range b.chainsForRule(rule) {
		conn.AddRule(&nftables.Rule{
			Table:    b.table,
			Chain:    ch,
			UserData: []byte(nftUserDataPrefix + rule.ID),
			Exprs:    exprs,
		})
	}
}

func (b *nftablesBackend) applySynProxyLocked(conn *nftables.Conn, rule Rule) {
	tag := []byte(nftUserDataPrefix + rule.ID)

	// Stage 1: raw PREROUTING notrack on pre-DNAT host DstPort.
	conn.AddRule(&nftables.Rule{
		Table:    b.table,
		Chain:    b.preroutingCh,
		UserData: tag,
		Exprs:    buildSynNotrackExprs(rule.DstPort),
	})

	// Stage 2a: INPUT synproxy for host-local services.
	inSP, inDrop := buildSynProxyFilterExprs(rule.DstPort)
	conn.AddRule(&nftables.Rule{Table: b.table, Chain: b.synproxyInCh, UserData: tag, Exprs: inSP})
	conn.AddRule(&nftables.Rule{Table: b.table, Chain: b.synproxyInCh, UserData: tag, Exprs: inDrop})

	// Stage 2b: FORWARD synproxy for DNAT'd container services (ContainerPort if mapped, else DstPort).
	fwdPort := rule.DstPort
	if rule.ContainerPort > 0 {
		fwdPort = rule.ContainerPort
	}
	fwSP, fwDrop := buildSynProxyFilterExprs(fwdPort)
	conn.AddRule(&nftables.Rule{Table: b.table, Chain: b.synproxyFwCh, UserData: tag, Exprs: fwSP})
	conn.AddRule(&nftables.Rule{Table: b.table, Chain: b.synproxyFwCh, UserData: tag, Exprs: fwDrop})
}

func (b *nftablesBackend) dropSetFor(rule Rule) *nftables.Set {
	isV4 := rule.Prefix.Addr().Is4()
	if rule.Direction == protocol.DirectionEgress {
		if isV4 {
			return b.sets[nftSetDropOutV4]
		}
		return b.sets[nftSetDropOutV6]
	}
	if isV4 {
		return b.sets[nftSetDropInV4]
	}
	return b.sets[nftSetDropInV6]
}

func (b *nftablesBackend) chainsForRule(rule Rule) []*nftables.Chain {
	if rule.Action == ActionSynProxy {
		return []*nftables.Chain{b.preroutingCh, b.synproxyInCh, b.synproxyFwCh}
	}
	if rule.Direction == protocol.DirectionEgress {
		return []*nftables.Chain{b.outputCh, b.forwardOutCh}
	}
	return []*nftables.Chain{b.preroutingCh}
}
