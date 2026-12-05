package fleet

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const (
	sseClientBuffer = 16
	ssePingInterval = 15 * time.Second
)

type sseMessage struct {
	Event     string    `json:"event"`
	Reason    string    `json:"reason,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

type sseBroker struct {
	mu      sync.Mutex
	clients map[chan sseMessage]struct{}
}

func newSSEBroker() *sseBroker {
	return &sseBroker{
		clients: make(map[chan sseMessage]struct{}),
	}
}

func (b *sseBroker) subscribe() (chan sseMessage, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.clients) >= MaxSSEClients {
		return nil, false
	}
	ch := make(chan sseMessage, sseClientBuffer)
	b.clients[ch] = struct{}{}
	return ch, true
}

func (b *sseBroker) unsubscribe(ch chan sseMessage) {
	b.mu.Lock()
	delete(b.clients, ch)
	b.mu.Unlock()
}

func (b *sseBroker) broadcast(event, reason string, now time.Time) {
	if b == nil {
		return
	}
	msg := sseMessage{Event: event, Reason: reason, Timestamp: now}
	b.mu.Lock()
	for ch := range b.clients {
		select {
		case ch <- msg:
		default:
			// Drop if client is slow; dashboard refreshes full snapshot on next tick.
		}
	}
	b.mu.Unlock()
}

func (h *Hub) handleEvents(w http.ResponseWriter, r *http.Request, _ authIdentity) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	ch, ok := h.sse.subscribe()
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too many active event streams"})
		return
	}
	defer h.sse.unsubscribe(ch)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	// Send initial connected event immediately so UI marks SSE live.
	writeSSEFrame(w, flusher, sseMessage{Event: "connected", Timestamp: h.clk.Now().UTC()})

	ping := time.NewTicker(ssePingInterval)
	defer ping.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			writeSSEFrame(w, flusher, msg)
		case <-ping.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func writeSSEFrame(w http.ResponseWriter, flusher http.Flusher, msg sseMessage) {
	raw, err := json.Marshal(msg)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", msg.Event, raw)
	flusher.Flush()
}
