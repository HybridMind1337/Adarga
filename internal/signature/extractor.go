// Package signature extracts narrow, low-false-positive XDPFilter drop rules
// (packet length, TTL, source port, and up to 2 offset+value+mask payload clauses)
// from sampled spoofed-flood traffic validated against clean baseline samples.
package signature

import (
	"fmt"
	"slices"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	dominantHeaderThreshold = 0.85
	maxBaselineHeaderRate   = 0.15
	minClauseBytes          = 2
	byteCardinality         = 256
	syntheticValidationMono = uint64(1_000_000_000)
)

// Extractor derives a verified capture.XDPFilter from attack vs baseline samples.
type Extractor interface {
	Extract(
		attack []capture.PacketSample,
		baseline []capture.PacketSample,
		dstPort uint16,
		transport protocol.Transport,
	) (capture.XDPFilter, bool)
}

// StatisticalExtractor implements Extractor by mining invariant header and L4
// payload byte sequences and validating recall & false-positive ceilings.
type StatisticalExtractor struct{}

// NewExtractor constructs the default StatisticalExtractor.
func NewExtractor() *StatisticalExtractor { return &StatisticalExtractor{} }

// Extract builds a candidate XDPFilter for (dstPort, transport) and accepts it
// ONLY if attack recall >= defaults.SignatureMinAttackRecall (80%) AND baseline
// false-positive rate <= defaults.SignatureMaxBaselineFPR (1%).
func (e *StatisticalExtractor) Extract(
	attack []capture.PacketSample,
	baseline []capture.PacketSample,
	dstPort uint16,
	transport protocol.Transport,
) (capture.XDPFilter, bool) {
	att := filterSamples(attack, dstPort, transport)
	if len(att) < defaults.SignatureMinAttackSamples {
		return capture.XDPFilter{}, false
	}
	base := filterSamples(baseline, dstPort, transport)

	cand := capture.XDPFilter{
		ID:            fmt.Sprintf("sig-%s-%d", transport, dstPort),
		DstPort:       dstPort,
		Transport:     transport,
		Duration:      defaults.ShieldModeTTL,
		ExpiresMonoNS: syntheticValidationMono,
	}

	hasDiscriminator := false

	if minL, maxL, ok := dominantLengthBand(att, base); ok {
		cand.MinLen = minL
		cand.MaxLen = maxL
		hasDiscriminator = true
	}
	if ttl, ok := dominantTTL(att, base); ok {
		cand.TTL = ttl
		hasDiscriminator = true
	}
	if spMin, spMax, ok := dominantSrcPort(att, base); ok {
		cand.SrcPortMin = spMin
		cand.SrcPortMax = spMax
		hasDiscriminator = true
	}

	clauses := extractPayloadClauses(att, base)
	for i := range min(len(clauses), capture.MaxPayloadMatches) {
		cand.Matches[i] = clauses[i]
		cand.MatchCount++
		hasDiscriminator = true
	}

	if !hasDiscriminator {
		return capture.XDPFilter{}, false
	}

	if !validateCandidate(cand, att, base) {
		return capture.XDPFilter{}, false
	}

	// Clear synthetic validation timestamp so capture.ApplyXDPFilter computes a
	// fresh CLOCK_MONOTONIC deadline from live kernel monotonic time.
	cand.ExpiresMonoNS = 0
	return cand, true
}

func filterSamples(in []capture.PacketSample, dstPort uint16, tr protocol.Transport) []capture.PacketSample {
	out := make([]capture.PacketSample, 0, len(in))
	for i := range in {
		s := in[i]
		if dstPort > 0 && s.DstPort != dstPort {
			continue
		}
		if tr != protocol.TransportAny && s.Transport != tr {
			continue
		}
		out = append(out, s)
	}
	return out
}

func dominantLengthBand(att, base []capture.PacketSample) (minLen, maxLen uint16, ok bool) {
	counts := make(map[uint16]int)
	for i := range att {
		counts[att[i].Length]++
	}
	var bestLen uint16
	bestCnt := 0
	for l, c := range counts {
		if c > bestCnt {
			bestLen = l
			bestCnt = c
		}
	}
	if bestLen == 0 || float64(bestCnt)/float64(len(att)) < dominantHeaderThreshold {
		return 0, 0, false
	}
	if len(base) > 0 {
		baseMatch := 0
		for i := range base {
			if base[i].Length == bestLen {
				baseMatch++
			}
		}
		if float64(baseMatch)/float64(len(base)) > maxBaselineHeaderRate {
			return 0, 0, false
		}
	}
	return bestLen, bestLen, true
}

func dominantTTL(att, base []capture.PacketSample) (uint8, bool) {
	var counts [byteCardinality]int
	for i := range att {
		counts[att[i].TTL]++
	}
	var bestTTL uint8
	bestCnt := 0
	for ttl, c := range &counts {
		if ttl > 0 && c > bestCnt {
			bestTTL = uint8(ttl)
			bestCnt = c
		}
	}
	if bestTTL == 0 || float64(bestCnt)/float64(len(att)) < dominantHeaderThreshold {
		return 0, false
	}
	if len(base) > 0 {
		baseMatch := 0
		for i := range base {
			if base[i].TTL == bestTTL {
				baseMatch++
			}
		}
		if float64(baseMatch)/float64(len(base)) > maxBaselineHeaderRate {
			return 0, false
		}
	}
	return bestTTL, true
}

func dominantSrcPort(att, base []capture.PacketSample) (minPort, maxPort uint16, ok bool) {
	counts := make(map[uint16]int)
	for i := range att {
		if att[i].SrcPort > 0 {
			counts[att[i].SrcPort]++
		}
	}
	var bestPort uint16
	bestCnt := 0
	for p, c := range counts {
		if c > bestCnt {
			bestPort = p
			bestCnt = c
		}
	}
	if bestPort == 0 || float64(bestCnt)/float64(len(att)) < dominantHeaderThreshold {
		return 0, 0, false
	}
	if len(base) > 0 {
		baseMatch := 0
		for i := range base {
			if base[i].SrcPort == bestPort {
				baseMatch++
			}
		}
		if float64(baseMatch)/float64(len(base)) > maxBaselineHeaderRate {
			return 0, 0, false
		}
	}
	return bestPort, bestPort, true
}

func extractPayloadClauses(att, base []capture.PacketSample) []capture.PayloadMatch {
	invariantVal, isInvariant := findInvariantBytes(att)

	var runs []capture.PayloadMatch
	pos := 0
	for pos < capture.SamplePayloadBytes {
		if !isInvariant[pos] {
			pos++
			continue
		}
		start := pos
		for pos < capture.SamplePayloadBytes && isInvariant[pos] && pos-start < capture.MaxPayloadMatchLen {
			pos++
		}
		runLen := pos - start
		if runLen < minClauseBytes {
			continue
		}
		var m capture.PayloadMatch
		m.Offset = uint16(start)
		m.Length = uint8(runLen) //nolint:gosec // Bounded by MaxPayloadMatchLen (16).
		for j := range runLen {
			m.Value[j] = invariantVal[start+j]
			m.Mask[j] = 0xFF
		}
		if !clauseMatchesBaselineTooOften(m, base) {
			runs = append(runs, m)
		}
	}

	slices.SortFunc(runs, func(a, b capture.PayloadMatch) int {
		if a.Length != b.Length {
			if a.Length > b.Length {
				return -1
			}
			return 1
		}
		return int(a.Offset) - int(b.Offset)
	})
	return runs
}

func findInvariantBytes(att []capture.PacketSample) (vals [capture.SamplePayloadBytes]byte, ok [capture.SamplePayloadBytes]bool) {
	for pos := range capture.SamplePayloadBytes {
		var freq [byteCardinality]int
		present := 0
		for i := range att {
			if pos < int(att[i].PayloadLen) {
				freq[att[i].Payload[pos]]++
				present++
			}
		}
		if present < defaults.SignatureMinAttackSamples {
			continue
		}
		var topByte byte
		topCnt := 0
		for b, c := range &freq {
			if c > topCnt {
				topByte = byte(b)
				topCnt = c
			}
		}
		if float64(topCnt)/float64(len(att)) >= defaults.SignatureByteConsistency {
			vals[pos] = topByte
			ok[pos] = true
		}
	}
	return vals, ok
}

func clauseMatchesBaselineTooOften(m capture.PayloadMatch, base []capture.PacketSample) bool {
	if len(base) == 0 {
		return false
	}
	matched := 0
	for i := range base {
		s := base[i]
		end := int(m.Offset) + int(m.Length)
		if end > int(s.PayloadLen) {
			continue
		}
		eq := true
		for j := range int(m.Length) {
			if (s.Payload[int(m.Offset)+j] & m.Mask[j]) != (m.Value[j] & m.Mask[j]) {
				eq = false
				break
			}
		}
		if eq {
			matched++
		}
	}
	return float64(matched)/float64(len(base)) > defaults.SignatureMaxBaselineFPR
}

func validateCandidate(cand capture.XDPFilter, att, base []capture.PacketSample) bool {
	attHits := 0
	for i := range att {
		if capture.MatchXDPFilter(cand, att[i], syntheticValidationMono) {
			attHits++
		}
	}
	if float64(attHits)/float64(len(att)) < defaults.SignatureMinAttackRecall {
		return false
	}

	if len(base) == 0 {
		return true
	}
	baseHits := 0
	for i := range base {
		if capture.MatchXDPFilter(cand, base[i], syntheticValidationMono) {
			baseHits++
		}
	}
	return float64(baseHits)/float64(len(base)) <= defaults.SignatureMaxBaselineFPR
}
