//go:build linux

package learn

import (
	"net/netip"
	"testing"

	"github.com/ti-mo/conntrack"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestIsAssuredEstablishedTCP(t *testing.T) {
	t.Parallel()

	src := netip.MustParseAddr("198.51.100.7")

	udpFlow := conntrack.Flow{
		Status: conntrack.StatusAssured,
		TupleOrig: conntrack.Tuple{
			IP:    conntrack.IPTuple{SourceAddress: src},
			Proto: conntrack.ProtoTuple{Protocol: protocol.IPProtoUDP},
		},
	}
	if isAssuredEstablishedTCP(&udpFlow) {
		t.Fatal("UDP flow must not pass TCP conntrack handshake check")
	}

	unassuredTCP := conntrack.Flow{
		Status:    conntrack.StatusSeenReply,
		ProtoInfo: conntrack.ProtoInfo{TCP: &conntrack.ProtoInfoTCP{State: tcpConntrackEstablished}},
		TupleOrig: conntrack.Tuple{
			IP:    conntrack.IPTuple{SourceAddress: src},
			Proto: conntrack.ProtoTuple{Protocol: protocol.IPProtoTCP},
		},
	}
	if isAssuredEstablishedTCP(&unassuredTCP) {
		t.Fatal("unassured TCP flow must not pass")
	}

	synRecvTCP := conntrack.Flow{
		Status:    conntrack.StatusAssured,
		ProtoInfo: conntrack.ProtoInfo{TCP: &conntrack.ProtoInfoTCP{State: 2}},
		TupleOrig: conntrack.Tuple{
			IP:    conntrack.IPTuple{SourceAddress: src},
			Proto: conntrack.ProtoTuple{Protocol: protocol.IPProtoTCP},
		},
	}
	if isAssuredEstablishedTCP(&synRecvTCP) {
		t.Fatal("non-ESTABLISHED TCP flow must not pass")
	}

	validTCP := conntrack.Flow{
		Status:    conntrack.StatusAssured,
		ProtoInfo: conntrack.ProtoInfo{TCP: &conntrack.ProtoInfoTCP{State: tcpConntrackEstablished}},
		TupleOrig: conntrack.Tuple{
			IP:    conntrack.IPTuple{SourceAddress: src},
			Proto: conntrack.ProtoTuple{Protocol: protocol.IPProtoTCP},
		},
	}
	if !isAssuredEstablishedTCP(&validTCP) {
		t.Fatal("ESTABLISHED + ASSURED TCP flow must pass")
	}
}
