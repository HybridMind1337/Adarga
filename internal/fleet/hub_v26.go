package fleet

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/respond"
	"github.com/hybridmind1337/adarga/internal/store"
)

const (
	historySampleMinGap = 10 * time.Second
	maxPCAPIDLen        = 96
)

var safePCAPIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$`)

type authIdentity struct {
	role       string
	actor      string
	scopeGroup string
}

type storedPCAP struct {
	meta PCAPMeta
	data []byte
}

// ParseOperatorTokens parses comma-separated "name:token" pairs from
// ADARGA_FLEET_OPERATORS or --operators into a map of actor name -> secret token.
func ParseOperatorTokens(raw string) map[string]string {
	out := make(map[string]string)
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, tok, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		name = sanitizeLogField(name)
		tok = strings.TrimSpace(tok)
		if name != "" && tok != "" {
			out[name] = tok
		}
	}
	return out
}

// ParseTenantViewers parses comma-separated "actor:group:token" entries from
// ADARGA_FLEET_TENANT_VIEWERS or --tenant-viewers for multi-tenant read-only access.
func ParseTenantViewers(raw string) []TenantViewer {
	var out []TenantViewer
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		actor, rest, ok1 := strings.Cut(part, ":")
		group, tok, ok2 := strings.Cut(rest, ":")
		if !ok1 || !ok2 {
			continue
		}
		actor = sanitizeLogField(actor)
		group = sanitizeLogField(group)
		tok = strings.TrimSpace(tok)
		if actor != "" && group != "" && tok != "" {
			out = append(out, TenantViewer{Actor: actor, Group: group, Token: tok})
		}
	}
	return out
}

func (h *Hub) filterSnapshotForScopeLocked(
	scopeGroup string,
	nodes []NodeHeartbeat,
	bans []SharedBan,
	incidents []SharedIncident,
	pcaps []PCAPMeta,
) ([]NodeHeartbeat, []SharedBan, []SharedIncident, []PCAPMeta) {
	if scopeGroup == "" {
		return nodes, bans, incidents, pcaps
	}
	allowedNodes := make(map[string]struct{})
	fNodes := make([]NodeHeartbeat, 0, len(nodes))
	for i := range nodes {
		if strings.EqualFold(nodes[i].Group, scopeGroup) {
			fNodes = append(fNodes, nodes[i])
			allowedNodes[nodes[i].Name] = struct{}{}
		}
	}
	fBans := make([]SharedBan, 0, len(bans))
	for i := range bans {
		if _, ok := allowedNodes[bans[i].SourceNode]; ok {
			fBans = append(fBans, bans[i])
		}
	}
	fIncs := make([]SharedIncident, 0, len(incidents))
	for i := range incidents {
		if _, ok := allowedNodes[incidents[i].NodeName]; ok {
			fIncs = append(fIncs, incidents[i])
		}
	}
	fPCAPs := make([]PCAPMeta, 0, len(pcaps))
	for i := range pcaps {
		if _, ok := allowedNodes[pcaps[i].NodeName]; ok {
			fPCAPs = append(fPCAPs, pcaps[i])
		}
	}
	return fNodes, fBans, fIncs, fPCAPs
}

func (h *Hub) handleSetGeoShield(w http.ResponseWriter, r *http.Request, id authIdentity) {
	var body struct {
		AllowedCountries []string `json:"allowed_countries"`
		AllowedASNs      []uint32 `json:"allowed_asns"`
		TTLSeconds       int64    `json:"ttl_seconds"`
		Reason           string   `json:"reason"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if len(body.AllowedCountries) == 0 && len(body.AllowedASNs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one allowed country (ISO-2) or ASN is required"})
		return
	}
	ttl := time.Duration(body.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = defaults.GeoShieldDefaultTTL
	}
	ttl = min(ttl, defaults.GeoShieldMaxTTL)
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = "emergency GeoIP/ASN shield"
	}

	now := h.clk.Now().UTC()
	pol := respond.GeoShieldPolicy{
		Active:           true,
		AllowedCountries: body.AllowedCountries,
		AllowedASNs:      body.AllowedASNs,
		ExpiresAt:        now.Add(ttl),
		IssuedBy:         id.actor,
		Reason:           reason,
	}

	h.geoShield.Set(pol, now)
	active := h.geoShield.Snapshot(now)
	if !active.Active {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no valid ISO-2 country codes or ASNs supplied"})
		return
	}

	h.mu.Lock()
	detail := fmt.Sprintf("countries=%s asns=%v ttl=%s reason=%s", strings.Join(active.AllowedCountries, ","), active.AllowedASNs, ttl, reason)
	h.recordAuditLocked(r.Context(), "geoshield_enable", "fleet", id.actor, detail, now)
	h.persistGeoShieldLocked(r.Context(), active)
	h.mu.Unlock()
	h.sse.broadcast("geoshield", "enabled", now)

	writeJSON(w, http.StatusOK, active)
}

func (h *Hub) handleDisableGeoShield(w http.ResponseWriter, r *http.Request, id authIdentity) {
	now := h.clk.Now().UTC()
	h.geoShield.Disable()

	h.mu.Lock()
	h.recordAuditLocked(r.Context(), "geoshield_disable", "fleet", id.actor, "disabled emergency GeoIP/ASN shield", now)
	h.persistGeoShieldLocked(r.Context(), respond.GeoShieldPolicy{})
	h.mu.Unlock()
	h.sse.broadcast("geoshield", "disabled", now)

	writeJSON(w, http.StatusOK, map[string]bool{"active": false})
}

func (h *Hub) handleBulkNodeCommand(w http.ResponseWriter, r *http.Request, id authIdentity) {
	var body struct {
		Action string `json:"action"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !isValidNodeAction(body.Action) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid bulk node action"})
		return
	}

	now := h.clk.Now().UTC()
	cmd := NodeCommand{
		Action:   body.Action,
		IssuedAt: now,
		IssuedBy: id.actor,
	}

	h.mu.Lock()
	count := 0
	for name := range h.nodes {
		h.commands[name] = cmd
		count++
	}
	h.recordAuditLocked(
		r.Context(),
		"fleet_bulk_"+body.Action,
		fmt.Sprintf("%d node(s)", count),
		id.actor,
		fmt.Sprintf("queued %s command across %d registered fleet node(s)", body.Action, count),
		now,
	)
	h.mu.Unlock()
	h.sse.broadcast("command", "all", now)

	writeJSON(w, http.StatusOK, map[string]any{"queued": count, "action": body.Action})
}

func (h *Hub) handleUploadPCAP(w http.ResponseWriter, r *http.Request, _ authIdentity) {
	nodeName := sanitizeLogField(r.Header.Get("X-Adarga-Node"))
	filename := sanitizeLogField(r.Header.Get("X-Adarga-Filename"))
	if nodeName == "" || filename == "" || !safePCAPIDRe.MatchString(filename) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid X-Adarga-Node and X-Adarga-Filename headers are required"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxHubPCAPBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read pcap body failed"})
		return
	}
	if len(raw) == 0 || len(raw) > MaxHubPCAPBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "pcap must be between 1 byte and 2 MiB"})
		return
	}

	now := h.clk.Now().UTC()
	id := sanitizePCAPID(fmt.Sprintf("%s-%d-%s", nodeName, now.Unix(), filename))
	meta := PCAPMeta{
		ID:        id,
		NodeName:  nodeName,
		Filename:  filename,
		SizeBytes: len(raw),
		CreatedAt: now,
	}

	h.mu.Lock()
	h.pcaps[id] = storedPCAP{meta: meta, data: raw}
	h.trimPCAPsLocked()
	h.recordAuditLocked(r.Context(), "pcap_uploaded", nodeName, nodeName, fmt.Sprintf("%s (%d bytes)", filename, len(raw)), now)
	h.mu.Unlock()
	h.sse.broadcast("pcap", id, now)

	writeJSON(w, http.StatusOK, meta)
}

func (h *Hub) handleDownloadPCAP(w http.ResponseWriter, r *http.Request, id authIdentity) {
	pcapID := r.PathValue("id")
	if !safePCAPIDRe.MatchString(pcapID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid pcap id"})
		return
	}
	h.mu.Lock()
	item, ok := h.pcaps[pcapID]
	scopeAllowed := true
	if ok && id.scopeGroup != "" {
		node, exists := h.nodes[item.meta.NodeName]
		scopeAllowed = exists && strings.EqualFold(node.Group, id.scopeGroup)
	}
	h.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pcap not found"})
		return
	}
	if !scopeAllowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "pcap outside tenant scope"})
		return
	}

	safeName := item.meta.Filename
	if !safePCAPIDRe.MatchString(safeName) {
		safeName = pcapID + ".pcap"
	}
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", safeName))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if _, wErr := w.Write(item.data); wErr != nil {
		h.log.WarnContext(r.Context(), "fleet hub pcap write failed", "id", pcapID, "error", wErr)
	}
}

func (h *Hub) trimPCAPsLocked() {
	for len(h.pcaps) > MaxHubPCAPs {
		var oldestID string
		var oldestAt time.Time
		for id := range h.pcaps {
			cur := h.pcaps[id].meta.CreatedAt
			if oldestID == "" || cur.Before(oldestAt) {
				oldestID = id
				oldestAt = cur
			}
		}
		if oldestID == "" {
			break
		}
		delete(h.pcaps, oldestID)
	}
}

func (h *Hub) sortedPCAPsLocked() []PCAPMeta {
	out := make([]PCAPMeta, 0, len(h.pcaps))
	for id := range h.pcaps {
		out = append(out, h.pcaps[id].meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (h *Hub) recordHistoryPointLocked(ctx context.Context, now time.Time) {
	if len(h.history) > 0 && now.Sub(h.history[len(h.history)-1].Timestamp) < historySampleMinGap {
		return
	}
	var sample TelemetrySample
	sample.Timestamp = now
	for name := range h.nodes {
		n := h.nodes[name]
		if now.Sub(n.LastSeen) <= h.staleAfter {
			sample.NodesUp++
			sample.IngressPS += n.IngressPPS
			sample.IngressBS += n.IngressBPS
			sample.EgressPPS += n.EgressPPS
			sample.DroppedPS += n.DroppedPPS
		}
	}
	h.history = append(h.history, sample)
	if len(h.history) > MaxHistorySamples {
		h.history = h.history[len(h.history)-MaxHistorySamples:]
	}
	h.persistHistoryLocked(ctx)
}

func (h *Hub) copyHistoryLocked() []TelemetrySample {
	out := make([]TelemetrySample, len(h.history))
	copy(out, h.history)
	return out
}

func (h *Hub) loadPersistedV26State(ctx context.Context) {
	if h.st == nil {
		return
	}
	var savedInc []SharedIncident
	if err := h.st.GetJSON(ctx, store.BucketMeta, MetaKeyIncidents, &savedInc); err == nil {
		for i := range savedInc {
			h.upsertIncidentLocked(savedInc[i])
		}
	}
	var savedHist []TelemetrySample
	if err := h.st.GetJSON(ctx, store.BucketMeta, MetaKeyHistory, &savedHist); err == nil {
		if len(savedHist) > MaxHistorySamples {
			savedHist = savedHist[len(savedHist)-MaxHistorySamples:]
		}
		h.history = savedHist
	}
	var savedGeo respond.GeoShieldPolicy
	if err := h.st.GetJSON(ctx, store.BucketMeta, MetaKeyGeoShield, &savedGeo); err == nil {
		h.geoShield.Set(savedGeo, h.clk.Now().UTC())
	}
}

func (h *Hub) persistIncidentsLocked(ctx context.Context) {
	if h.st == nil {
		return
	}
	if err := h.st.PutJSON(ctx, store.BucketMeta, MetaKeyIncidents, h.sortedIncidentsLocked()); err != nil {
		h.log.WarnContext(ctx, "failed to persist fleet incidents", "error", err)
	}
}

func (h *Hub) persistHistoryLocked(ctx context.Context) {
	if h.st == nil {
		return
	}
	if err := h.st.PutJSON(ctx, store.BucketMeta, MetaKeyHistory, h.history); err != nil {
		h.log.WarnContext(ctx, "failed to persist fleet telemetry history", "error", err)
	}
}

func (h *Hub) persistGeoShieldLocked(ctx context.Context, pol respond.GeoShieldPolicy) {
	if h.st == nil {
		return
	}
	if err := h.st.PutJSON(ctx, store.BucketMeta, MetaKeyGeoShield, pol); err != nil {
		h.log.WarnContext(ctx, "failed to persist fleet geoshield", "error", err)
	}
}

func sanitizePCAPID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= maxPCAPIDLen {
			break
		}
	}
	res := strings.TrimLeft(b.String(), "._-")
	if res == "" {
		return "capture.pcap"
	}
	return res
}
