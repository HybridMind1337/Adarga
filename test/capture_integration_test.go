//go:build linux && integration

package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	xdpTestUDPPort = 27015
	afpTestUDPPort = 27016
)

func TestCaptureXDPAndTCEgressLiveNetns(t *testing.T) {
	setupNetnsLab(t)
	ctx := t.Context()

	src, err := capture.Open(ctx, capture.Options{
		Interface:       "veth_ext",
		ForceGenericXDP: true,
		SampleEvery:     1,
		MaxSamplesSec:   1000,
	})
	if err != nil {
		t.Fatalf("capture.Open(XDP): %v", err)
	}
	t.Cleanup(func() {
		if closeErr := src.Close(); closeErr != nil {
			t.Logf("close XDP source: %v", closeErr)
		}
	})

	if src.Mode() != capture.ModeXDPGeneric {
		t.Fatalf("Mode() = %s, want xdp_generic", src.Mode())
	}
	if src.EgressMode() != capture.EgressModeTCX && src.EgressMode() != capture.EgressModeTCClsact {
		t.Fatalf("EgressMode() = %s, want tcx or tc_clsact", src.EgressMode())
	}

	sampleCtx, cancelSamples := context.WithCancel(ctx)
	sampleCh := make(chan capture.PacketSample, 128)
	sampleDone := make(chan error, 1)
	go func() {
		sampleDone <- src.Samples(sampleCtx, sampleCh)
	}()
	t.Cleanup(func() {
		cancelSamples()
		if sampleErr := <-sampleDone; sampleErr != nil {
			t.Errorf("XDP Samples exited with error: %v", sampleErr)
		}
	})

	col, err := metrics.NewCollector(src, nil)
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	if _, seedErr := col.Poll(ctx); seedErr != nil {
		t.Fatalf("seed metrics poll: %v", seedErr)
	}

	// Send real ingress UDP packets (GoldSrc A2S payload) + real egress TCP traffic.
	a2sPayload := []byte{0xff, 0xff, 0xff, 0xff, 'T', 'S', 'o', 'u', 'r', 'c', 'e'}
	udpTarget := fmt.Sprintf("%s:%d", hostExtIP, xdpTestUDPPort)
	gotUDP, err := sendCustomUDPBurstFromClientNS(attackerIP, udpTarget, a2sPayload, 10)
	if err != nil || gotUDP != 10 {
		t.Fatalf("baseline XDP UDP burst got (%d/10, %v)", gotUDP, err)
	}
	mustDialOK(ctx, t, nsContainer, containerIP, fmt.Sprintf("%s:%d", externalC2IP, externalC2Port), "egress TC traffic")

	// Verify kernel per-CPU counters + LRU talkers + rolling metrics.
	counters, err := src.Counters(ctx)
	if err != nil {
		t.Fatalf("src.Counters: %v", err)
	}
	var seenInUDP, seenOutTCP bool
	for _, c := range counters {
		if c.Direction == protocol.DirectionIngress && c.Transport == protocol.TransportUDP && c.DstPort == xdpTestUDPPort && c.Packets >= 10 {
			seenInUDP = true
		}
		if c.Direction == protocol.DirectionEgress && c.Transport == protocol.TransportTCP && c.DstPort == externalC2Port && c.Packets >= 1 {
			seenOutTCP = true
		}
	}
	if !seenInUDP {
		t.Fatalf("XDP ingress counters missing UDP:%d packets >= 10: %+v", xdpTestUDPPort, counters)
	}
	if !seenOutTCP {
		t.Fatalf("TC egress counters missing TCP:%d packets >= 1: %+v", externalC2Port, counters)
	}

	talkers, err := src.TopTalkers(ctx, 20)
	if err != nil {
		t.Fatalf("src.TopTalkers: %v", err)
	}
	wantAttacker := netip.MustParseAddr(attackerIP)
	foundAttacker := false
	for _, tk := range talkers {
		if tk.SrcIP == wantAttacker && tk.DstPort == xdpTestUDPPort && tk.Packets >= 10 {
			foundAttacker = true
			break
		}
	}
	if !foundAttacker {
		t.Fatalf("TopTalkers missing attacker %s on port %d: %+v", attackerIP, xdpTestUDPPort, talkers)
	}

	// Verify BPF ringbuf sample arrived with exact payload bytes.
	waitForSample(t, sampleCh, xdpTestUDPPort, a2sPayload)

	// Verify metrics collector sees live non-zero rates.
	snap, err := col.Poll(ctx)
	if err != nil || snap.UDPPPS <= 0 || snap.EgressPPS <= 0 {
		t.Fatalf("metrics Poll = (%+v, %v), want UDPPPS>0 and EgressPPS>0", snap, err)
	}

	// Verify XDPFilter payload signature drops matching traffic while letting benign traffic
	// on the SAME port pass, then expires fail-open in kernel via CLOCK_MONOTONIC!
	var match capture.PayloadMatch
	match.Offset = 0
	match.Length = 4
	copy(match.Value[:], []byte{0xde, 0xad, 0xbe, 0xef})
	copy(match.Mask[:], []byte{0xff, 0xff, 0xff, 0xff})

	if fErr := src.ApplyXDPFilter(ctx, capture.XDPFilter{
		ID:         "bad-sig",
		DstPort:    xdpTestUDPPort,
		Transport:  protocol.TransportUDP,
		MatchCount: 1,
		Matches:    [capture.MaxPayloadMatches]capture.PayloadMatch{match},
		Duration:   2 * time.Second,
	}); fErr != nil {
		t.Fatalf("ApplyXDPFilter: %v", fErr)
	}

	badPayload := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02}
	goodPayload := []byte{0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02}

	droppedGot, err := sendCustomUDPBurstFromClientNS(attackerIP, udpTarget, badPayload, 8)
	if err != nil || droppedGot != 0 {
		t.Fatalf("XDP signature filter failed to drop bad payload: received %d/8 (err=%v)", droppedGot, err)
	}
	benignGot, err := sendCustomUDPBurstFromClientNS(whitelistedIP, udpTarget, goodPayload, 5)
	if err != nil || benignGot != 5 {
		t.Fatalf("XDP signature filter dropped benign payload on same port: received %d/5 (err=%v)", benignGot, err)
	}

	// Wait for CLOCK_MONOTONIC deadline to pass WITHOUT calling RemoveXDPFilter.
	time.Sleep(2500 * time.Millisecond)
	afterExpiryGot, err := sendCustomUDPBurstFromClientNS(attackerIP, udpTarget, badPayload, 5)
	if err != nil || afterExpiryGot != 5 {
		t.Fatalf("XDP filter did not fail-open after monotonic expiry: received %d/5 (err=%v)", afterExpiryGot, err)
	}
}

func TestCaptureAFPacketTPacketV3LiveNetns(t *testing.T) {
	setupNetnsLab(t)
	ctx := t.Context()

	src, err := capture.Open(ctx, capture.Options{
		Interface:     "veth_ext",
		ForceAFPacket: true,
		SampleEvery:   1,
		MaxSamplesSec: 1000,
	})
	if err != nil {
		t.Fatalf("capture.Open(AF_PACKET): %v", err)
	}
	t.Cleanup(func() {
		if closeErr := src.Close(); closeErr != nil {
			t.Logf("close AF_PACKET source: %v", closeErr)
		}
	})

	if src.Mode() != capture.ModeAFPacketTPacketV3 || src.EgressMode() != capture.EgressModeAFPacket {
		t.Fatalf("unexpected AF_PACKET modes: in=%s out=%s", src.Mode(), src.EgressMode())
	}

	sampleCtx, cancel := context.WithCancel(ctx)
	sampleCh := make(chan capture.PacketSample, 128)
	done := make(chan error, 1)
	go func() {
		done <- src.Samples(sampleCtx, sampleCh)
	}()
	t.Cleanup(func() {
		cancel()
		if sampleErr := <-done; sampleErr != nil {
			t.Errorf("AF_PACKET Samples exited with error: %v", sampleErr)
		}
	})

	// Give poll loop a brief moment to enter kernel poll.
	time.Sleep(50 * time.Millisecond)

	payload := []byte("AFPACKET_TP3_OK")
	udpTarget := fmt.Sprintf("%s:%d", hostExtIP, afpTestUDPPort)
	got, err := sendCustomUDPBurstFromClientNS(attackerIP, udpTarget, payload, 8)
	if err != nil || got != 8 {
		t.Fatalf("AF_PACKET UDP burst got (%d/8, %v)", got, err)
	}

	waitForSample(t, sampleCh, afpTestUDPPort, payload)

	counters, err := src.Counters(ctx)
	if err != nil {
		t.Fatalf("AF_PACKET Counters: %v", err)
	}
	found := false
	for _, c := range counters {
		if c.Transport == protocol.TransportUDP && c.DstPort == afpTestUDPPort && c.Packets >= 8 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("AF_PACKET Counters missing UDP:%d packets >= 8: %+v", afpTestUDPPort, counters)
	}

	raw, err := src.RawRingSnapshot(time.Minute)
	if err != nil || len(raw) == 0 {
		t.Fatalf("AF_PACKET RawRingSnapshot = (%d, %v), want > 0 raw frames", len(raw), err)
	}
}

func sendCustomUDPBurstFromClientNS(srcIP, dstAddr string, payload []byte, count int) (int, error) {
	pc, err := net.ListenPacket("udp4", dstAddr)
	if err != nil {
		return 0, fmt.Errorf("listen udp %s: %w", dstAddr, err)
	}
	defer func() { _ = pc.Close() }()

	received := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 256)
		for {
			if setErr := pc.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); setErr != nil {
				return
			}
			if _, _, rErr := pc.ReadFrom(buf); rErr != nil {
				return
			}
			received++
		}
	}()

	sendErr := runInNetns(nsClient, func() error {
		conn, dErr := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(srcIP)}, mustResolveUDP(dstAddr))
		if dErr != nil {
			return dErr
		}
		defer func() { _ = conn.Close() }()
		for range count {
			if _, wErr := conn.Write(payload); wErr != nil {
				return wErr
			}
		}
		return nil
	})
	<-done
	return received, sendErr
}

func waitForSample(t *testing.T, ch <-chan capture.PacketSample, dstPort uint16, wantPayload []byte) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case s := <-ch:
			if s.DstPort == dstPort && bytes.HasPrefix(s.Payload[:s.PayloadLen], wantPayload) {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for PacketSample on dstPort=%d with payload %x", dstPort, wantPayload)
		}
	}
}
