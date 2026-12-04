//go:build linux

package capture

import (
	"context"
	"log/slog"
)

// Open initializes the best available Linux capture engine ONCE at startup:
// XDP Native -> XDP Generic -> pure-Go AF_PACKET TPACKET_V3 fallback.
func Open(ctx context.Context, opts Options) (Source, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	if !opts.ForceAFPacket {
		src, err := OpenXDP(ctx, opts)
		if err == nil {
			logger.InfoContext(ctx, "packet capture initialized",
				"iface", opts.Interface,
				"mode", src.Mode().String(),
				"egress_mode", src.EgressMode().String(),
			)
			return src, nil
		}
		logger.WarnContext(ctx, "XDP attach failed; falling back to pure-Go AF_PACKET TPACKET_V3",
			"iface", opts.Interface,
			"err", err,
		)
	}

	af, err := OpenAFPacket(ctx, opts)
	if err != nil {
		return nil, err
	}
	logger.InfoContext(ctx, "packet capture initialized",
		"iface", opts.Interface,
		"mode", af.Mode().String(),
		"egress_mode", af.EgressMode().String(),
	)
	return af, nil
}
