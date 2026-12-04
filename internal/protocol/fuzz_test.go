package protocol_test

import (
	"bytes"
	"testing"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

func FuzzParseValveAndMinecraft(f *testing.F) {
	f.Add(protocol.BuildA2SInfoRequest(nil))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 'A', 1, 2, 3, 4})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 'I', 17, 'S', 0, 'M', 0, 'F', 0, 'G', 0, 0, 0, 1, 16})
	f.Add([]byte{0x05, 0x00, 0xff, 0x05, 0x01})

	f.Fuzz(func(t *testing.T, data []byte) {
		if info, err := protocol.ParseValveInfo(data); err == nil && info.Protocol == protocol.ProtocolUnknown {
			t.Fatalf("parsed Valve info with unknown protocol: %+v", info)
		}
		if tok, ok := protocol.ParseValveChallenge(data); ok && len(tok) != protocol.ValveChallengeLen {
			t.Fatalf("invalid challenge token length: %d", len(tok))
		}
		if v, err := protocol.ReadVarInt(bytes.NewReader(data)); err == nil {
			encoded := protocol.AppendVarInt(nil, v)
			if decoded, decErr := protocol.ReadVarInt(bytes.NewReader(encoded)); decErr != nil || decoded != v {
				t.Fatalf("VarInt round-trip mismatch for %d: got (%d, %v)", v, decoded, decErr)
			}
		}
	})
}
