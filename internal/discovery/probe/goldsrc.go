package probe

import "github.com/hybridmind1337/adarga/internal/protocol"

func init() {
	Register(func(deps Deps) Probe {
		return newValveProbe(protocol.ProtocolGoldSrc, deps.Timeout)
	})
}
