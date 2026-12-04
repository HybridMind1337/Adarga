package learn

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const gameChallengeTTL = 10 * time.Second

type challengeKey struct {
	ip      netip.Addr
	dstPort uint16
}

type pendingChallenge struct {
	token     uint32
	issuedAt  time.Time
	serviceID string
	proto     protocol.ID
}

// GameChallengeTracker verifies GoldSrc/Source bidirectional challenge exchanges
// inside a bounded LRU before ever granting ProofGameChallengeComplete.
// Single unverified client packets can NEVER create a reputation entry.
type GameChallengeTracker struct {
	engine  Engine
	pending lru.Store[challengeKey, pendingChallenge]
}

// NewGameChallengeTracker creates a bounded challenge verifier feeding engine.
func NewGameChallengeTracker(engine Engine) (*GameChallengeTracker, error) {
	pending, err := lru.New[challengeKey, pendingChallenge](defaults.MaxKeyedRateLimitEntries, nil)
	if err != nil {
		return nil, fmt.Errorf("create game challenge LRU: %w", err)
	}
	return &GameChallengeTracker{
		engine:  engine,
		pending: pending,
	}, nil
}

// RecordServerChallenge stores a challenge token sent BY the local game server
// TO clientIP (e.g. S2C_CHALLENGE 'A' + 4-byte token).
func (g *GameChallengeTracker) RecordServerChallenge(
	clientIP netip.Addr,
	serverPort uint16,
	token uint32,
	serviceID string,
	proto protocol.ID,
	at time.Time,
) {
	ip := netx.NormalizeAddr(clientIP)
	if !ip.IsValid() || token == 0 {
		return
	}
	g.pending.Put(challengeKey{ip: ip, dstPort: serverPort}, pendingChallenge{
		token:     token,
		issuedAt:  at.UTC(),
		serviceID: serviceID,
		proto:     proto,
	})
}

// VerifyClientEcho verifies that clientIP echoed the exact server-issued challenge
// token within gameChallengeTTL. On match, it consumes the token and records a
// ProofGameChallengeComplete handshake in Engine.
func (g *GameChallengeTracker) VerifyClientEcho(
	clientIP netip.Addr,
	serverPort uint16,
	echoedToken uint32,
	at time.Time,
) bool {
	ip := netx.NormalizeAddr(clientIP)
	if !ip.IsValid() || echoedToken == 0 {
		return false
	}

	key := challengeKey{ip: ip, dstPort: serverPort}
	pend, ok := g.pending.Get(key)
	if !ok {
		return false
	}

	utc := at.UTC()
	if utc.Sub(pend.issuedAt) > gameChallengeTTL || pend.token != echoedToken {
		if utc.Sub(pend.issuedAt) > gameChallengeTTL {
			g.pending.Delete(key)
		}
		return false
	}

	g.pending.Delete(key)
	if g.engine != nil {
		return g.engine.RecordHandshake(ip, pend.serviceID, pend.proto, utc, ProofGameChallengeComplete)
	}
	return true
}
