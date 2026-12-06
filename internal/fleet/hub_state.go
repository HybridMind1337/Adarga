package fleet

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/store"
)

func (h *Hub) authenticateIdentity(r *http.Request) (authIdentity, bool) {
	provided := extractBearerToken(r)
	if provided == "" {
		return authIdentity{}, false
	}
	if subtle.ConstantTimeCompare([]byte(provided), []byte(h.token)) == 1 {
		return authIdentity{role: RoleAdmin, actor: "hub-operator"}, true
	}
	for name, tok := range h.operators {
		if subtle.ConstantTimeCompare([]byte(provided), []byte(tok)) == 1 {
			return authIdentity{role: RoleAdmin, actor: name}, true
		}
	}
	if h.viewerToken != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(h.viewerToken)) == 1 {
		return authIdentity{role: RoleViewer, actor: "viewer"}, true
	}
	for _, tv := range h.tenantViewers {
		if subtle.ConstantTimeCompare([]byte(provided), []byte(tv.Token)) == 1 {
			return authIdentity{role: RoleViewer, actor: tv.Actor, scopeGroup: tv.Group}, true
		}
	}
	return authIdentity{}, false
}

func (h *Hub) withAdminAuth(next func(http.ResponseWriter, *http.Request, authIdentity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := h.authenticateIdentity(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if id.role != RoleAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "viewer role is read-only"})
			return
		}
		next(w, r, id)
	}
}

func (h *Hub) withReadAuth(next func(http.ResponseWriter, *http.Request, authIdentity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := h.authenticateIdentity(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r, id)
	}
}

func (h *Hub) handleBulkAddBan(w http.ResponseWriter, r *http.Request, id authIdentity) {
	var body struct {
		Prefixes   []string `json:"prefixes"`
		TTLSeconds int64    `json:"ttl_seconds"`
		Reason     string   `json:"reason"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if len(body.Prefixes) == 0 || len(body.Prefixes) > MaxBulkBanEntries {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("prefixes must contain 1..%d entries", MaxBulkBanEntries)})
		return
	}

	ttl := clampBanTTL(body.TTLSeconds)
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = "operator bulk fleet ban"
	}

	now := h.clk.Now().UTC()
	var added int
	var invalid []string

	h.mu.Lock()
	h.purgeExpiredLocked(now)
	for _, raw := range body.Prefixes {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		pfx, pErr := parseAddrOrPrefix(raw)
		if pErr != nil {
			invalid = append(invalid, raw)
			continue
		}
		ban := SharedBan{
			Prefix: pfx, Direction: protocol.DirectionIngress, Reason: reason,
			SourceNode: id.actor, CreatedAt: now, ExpiresAt: now.Add(ttl),
		}
		h.enrichBan(&ban)
		if h.upsertBanLocked(ban, id.actor, now) {
			added++
		}
	}
	if added > 0 {
		h.recordAuditLocked(r.Context(), "bulk_ban", fmt.Sprintf("%d prefix(es)", added), id.actor, reason, now)
		h.persistBansLocked(r.Context())
	}
	h.mu.Unlock()
	if added > 0 {
		h.sse.broadcast("ban", "bulk", now)
	}

	writeJSON(w, http.StatusOK, map[string]any{"added": added, "invalid": invalid})
}

func (h *Hub) handleAddWhitelist(w http.ResponseWriter, r *http.Request, id authIdentity) {
	var body struct {
		Prefix string `json:"prefix"`
		Reason string `json:"reason"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	pfx, err := parseAddrOrPrefix(body.Prefix)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = "operator fleet whitelist"
	}

	now := h.clk.Now().UTC()
	entry := WhitelistEntry{
		Prefix:  pfx,
		Reason:  reason,
		AddedBy: id.actor,
		AddedAt: now,
	}

	h.mu.Lock()
	if _, exists := h.whitelist[pfx]; !exists && len(h.whitelist) >= MaxFleetWhitelist {
		h.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "fleet whitelist capacity reached"})
		return
	}
	h.whitelist[pfx] = entry
	delete(h.bans, pfx)
	h.recordAuditLocked(r.Context(), "whitelist_add", pfx.String(), id.actor, reason, now)
	h.persistWhitelistLocked(r.Context())
	h.persistBansLocked(r.Context())
	h.mu.Unlock()
	h.sse.broadcast("whitelist", pfx.String(), now)

	writeJSON(w, http.StatusOK, entry)
}

func (h *Hub) handleRemoveWhitelist(w http.ResponseWriter, r *http.Request, id authIdentity) {
	h.handleRemovePrefix(w, r, id, func(ctx context.Context, pfx netip.Prefix, actor string, now time.Time) bool {
		_, existed := h.whitelist[pfx]
		delete(h.whitelist, pfx)
		if existed {
			h.recordAuditLocked(ctx, "whitelist_remove", pfx.String(), actor, "removed from fleet whitelist", now)
			h.persistWhitelistLocked(ctx)
		}
		return existed
	})
}

func (h *Hub) handleRemovePrefix(w http.ResponseWriter, r *http.Request, id authIdentity, removeLocked func(context.Context, netip.Prefix, string, time.Time) bool) {
	var body struct {
		Prefix string `json:"prefix"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	pfx, err := parseAddrOrPrefix(body.Prefix)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	now := h.clk.Now().UTC()
	h.mu.Lock()
	existed := removeLocked(r.Context(), pfx, id.actor, now)
	h.mu.Unlock()
	if existed {
		h.sse.broadcast("update", pfx.String(), now)
	}

	writeJSON(w, http.StatusOK, map[string]any{"removed": existed, "prefix": pfx.String()})
}

// CheckDeadNodes inspects all registered VPS nodes and triggers Hub-side Dead Man's
// Switch Discord alerts and audit events for any node newly transitioning offline.
func (h *Hub) CheckDeadNodes(ctx context.Context) []string {
	now := h.clk.Now().UTC()
	var newlyOffline []string

	h.mu.Lock()
	for name := range h.nodes {
		n := h.nodes[name]
		if now.Sub(n.LastSeen) > h.staleAfter && !h.offlineAlerted[name] {
			h.offlineAlerted[name] = true
			newlyOffline = append(newlyOffline, name)
			h.recordAuditLocked(
				ctx,
				"node_offline",
				name,
				"dead-mans-switch",
				fmt.Sprintf("no heartbeat for >%s (last seen %s)", h.staleAfter, n.LastSeen.Format(time.RFC3339)),
				now,
			)
		}
	}
	h.mu.Unlock()

	for _, name := range newlyOffline {
		h.emitNodeHealthAlert(ctx, name, false, now)
	}
	if len(newlyOffline) > 0 {
		h.sse.broadcast("node_offline", strings.Join(newlyOffline, ","), now)
	}
	return newlyOffline
}

func (h *Hub) runHealthMonitor(ctx context.Context) {
	ticker := time.NewTicker(h.monitorInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.CheckDeadNodes(ctx)
		}
	}
}

func (h *Hub) emitNodeHealthAlert(ctx context.Context, nodeName string, recovered bool, now time.Time) {
	if h.notifier == nil {
		return
	}
	meta := notify.HostMeta{Hostname: nodeName}
	var ev notify.Event
	if recovered {
		ev = notify.BuildLifecycleEvent(
			meta,
			notify.EventStartup,
			notify.ChannelInfo,
			fmt.Sprintf("Fleet Node Recovered: %s", nodeName),
			fmt.Sprintf("Node %s resumed heartbeat telemetry to Adarga Fleet Hub.", nodeName),
			now,
		)
	} else {
		ev = notify.BuildLifecycleEvent(
			meta,
			notify.EventKernelWarning,
			notify.ChannelCritical,
			fmt.Sprintf("Dead Man's Switch: Node %s OFFLINE", nodeName),
			fmt.Sprintf("Node %s missed heartbeats for >%s. Check for volumetric uplink saturation or host crash.", nodeName, h.staleAfter),
			now,
		)
	}
	if err := h.notifier.Send(ctx, ev); err != nil {
		safeNode := strings.ReplaceAll(strings.ReplaceAll(nodeName, "\n", ""), "\r", "")
		h.log.WarnContext(ctx, "hub discord health alert failed", "node", safeNode, "error", err)
	}
}

func (h *Hub) enrichBan(b *SharedBan) {
	if !b.Prefix.IsValid() {
		return
	}
	ip := b.Prefix.Addr()
	if b.Country == "" && h.countryDB != nil {
		if iso, ok := h.countryDB.LookupCountry(ip); ok {
			b.Country = iso
		}
	}
	if b.ASN == 0 && h.asnDB != nil {
		if asn, org, ok := h.asnDB.LookupASN(ip); ok {
			b.ASN = asn
			b.ASOrg = org
		}
	}
}

func (h *Hub) enrichIncident(inc *SharedIncident) {
	if len(inc.TopSources) == 0 {
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(inc.TopSources[0]))
	if err != nil {
		return
	}
	if inc.Country == "" && h.countryDB != nil {
		if iso, ok := h.countryDB.LookupCountry(ip); ok {
			inc.Country = iso
		}
	}
	if inc.ASN == 0 && h.asnDB != nil {
		if asn, org, ok := h.asnDB.LookupASN(ip); ok {
			inc.ASN = asn
			inc.ASOrg = org
		}
	}
}

func (h *Hub) upsertIncidentLocked(inc SharedIncident) {
	if inc.ID == "" {
		return
	}
	h.enrichIncident(&inc)
	h.incidents[inc.ID] = inc
	if len(h.incidents) <= MaxFleetIncidents {
		return
	}
	// Evict oldest incident when bounded capacity is exceeded.
	var oldestID string
	var oldestAt time.Time
	for id := range h.incidents {
		cur := h.incidents[id]
		if oldestID == "" || cur.StartedAt.Before(oldestAt) {
			oldestID = id
			oldestAt = cur.StartedAt
		}
	}
	if oldestID != "" {
		delete(h.incidents, oldestID)
	}
}

func (h *Hub) sortedIncidentsLocked() []SharedIncident {
	out := make([]SharedIncident, 0, len(h.incidents))
	for id := range h.incidents {
		out = append(out, h.incidents[id])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

func (h *Hub) sortedWhitelistLocked() []WhitelistEntry {
	out := make([]WhitelistEntry, 0, len(h.whitelist))
	for pfx := range h.whitelist {
		out = append(out, h.whitelist[pfx])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix.String() < out[j].Prefix.String() })
	return out
}

func (h *Hub) copyAuditLocked() []AuditEntry {
	out := make([]AuditEntry, len(h.audit))
	copy(out, h.audit)
	return out
}

func (h *Hub) recordAuditLocked(ctx context.Context, action, target, actor, detail string, now time.Time) {
	h.auditSeq++
	entry := AuditEntry{
		ID:        fmt.Sprintf("aud-%d-%d", now.Unix(), h.auditSeq),
		Action:    action,
		Target:    target,
		Actor:     actor,
		Detail:    detail,
		Timestamp: now,
	}
	h.audit = append([]AuditEntry{entry}, h.audit...)
	if len(h.audit) > MaxAuditEntries {
		h.audit = h.audit[:MaxAuditEntries]
	}
	h.persistAuditLocked(ctx)
}

func (h *Hub) loadPersistedWhitelistAndAudit(ctx context.Context) {
	if h.st == nil {
		return
	}
	var savedWL []WhitelistEntry
	if err := h.st.GetJSON(ctx, store.BucketMeta, MetaKeyWhitelist, &savedWL); err == nil {
		for _, entry := range savedWL {
			if entry.Prefix.IsValid() {
				h.whitelist[entry.Prefix.Masked()] = entry
			}
		}
	}
	var savedAudit []AuditEntry
	if err := h.st.GetJSON(ctx, store.BucketMeta, MetaKeyAuditLog, &savedAudit); err == nil {
		if len(savedAudit) > MaxAuditEntries {
			savedAudit = savedAudit[:MaxAuditEntries]
		}
		h.audit = savedAudit
	}
}

func (h *Hub) persistWhitelistLocked(ctx context.Context) {
	if h.st == nil {
		return
	}
	if err := h.st.PutJSON(ctx, store.BucketMeta, MetaKeyWhitelist, h.sortedWhitelistLocked()); err != nil {
		h.log.WarnContext(ctx, "failed to persist fleet whitelist", "error", err)
	}
}

func (h *Hub) persistAuditLocked(ctx context.Context) {
	if h.st == nil {
		return
	}
	if err := h.st.PutJSON(ctx, store.BucketMeta, MetaKeyAuditLog, h.audit); err != nil {
		h.log.WarnContext(ctx, "failed to persist fleet audit log", "error", err)
	}
}

func clampBanTTL(ttlSeconds int64) time.Duration {
	ttl := time.Duration(ttlSeconds) * time.Second
	if ttl <= 0 {
		return DefaultFleetBanTTL
	}
	return min(ttl, defaults.MaxRuleTTL)
}

func isValidNodeAction(action string) bool {
	switch action {
	case "panic", "resume", "notify_test", "update", "observe_on", "observe_off", "upload_pcap":
		return true
	default:
		return false
	}
}
