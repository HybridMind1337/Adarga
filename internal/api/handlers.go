package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/hybridmind1337/adarga/internal/forensics"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

type banRequest struct {
	Prefix    string             `json:"prefix"`
	Direction protocol.Direction `json:"direction"`
	TTL       time.Duration      `json:"ttl"`
	Reason    string             `json:"reason"`
}

type prefixRequest struct {
	Prefix       string `json:"prefix"`
	Reason       string `json:"reason,omitempty"`
	ConfirmAdmin bool   `json:"confirm_admin,omitempty"`
}

type notifyTestRequest struct {
	Channel string `json:"channel"`
}

func (s *ControlServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if s.deps.StatusFn == nil {
		s.writeJSON(r, w, StatusSnapshot{})
		return
	}
	s.writeJSON(r, w, s.deps.StatusFn(r.Context()))
}

func (s *ControlServer) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	if s.deps.Incidents == nil {
		s.writeJSON(r, w, []forensics.Record{})
		return
	}
	list, err := s.deps.Incidents.List(r.Context(), defaultIncidentLimit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []forensics.Record{}
	}
	s.writeJSON(r, w, list)
}

func (s *ControlServer) handleListBans(w http.ResponseWriter, r *http.Request) {
	if s.deps.Coordinator == nil {
		s.writeJSON(r, w, []respond.BanRecord{})
		return
	}
	bans, err := s.deps.Coordinator.ListBans(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if bans == nil {
		bans = []respond.BanRecord{}
	}
	s.writeJSON(r, w, bans)
}

func (s *ControlServer) handleBan(w http.ResponseWriter, r *http.Request) {
	if s.deps.Coordinator == nil {
		http.Error(w, "response coordinator unavailable", http.StatusServiceUnavailable)
		return
	}
	var req banRequest
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pfx, err := netx.ParsePrefixOrAddr(req.Prefix)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Direction == 0 {
		req.Direction = protocol.DirectionIngress
	}
	if err := s.deps.Coordinator.ManualBan(r.Context(), pfx, req.Direction, req.TTL, req.Reason); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *ControlServer) handleUnban(w http.ResponseWriter, r *http.Request) {
	if s.deps.Coordinator == nil {
		http.Error(w, "response coordinator unavailable", http.StatusServiceUnavailable)
		return
	}
	var req prefixRequest
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pfx, err := netx.ParsePrefixOrAddr(req.Prefix)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.deps.Coordinator.ManualUnban(r.Context(), pfx); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *ControlServer) handleListWhitelist(w http.ResponseWriter, r *http.Request) {
	if s.deps.Whitelist == nil {
		s.writeJSON(r, w, []whitelist.Entry{})
		return
	}
	s.writeJSON(r, w, s.deps.Whitelist.Entries())
}

func (s *ControlServer) handleAddWhitelist(w http.ResponseWriter, r *http.Request) {
	if s.deps.Whitelist == nil {
		http.Error(w, "whitelist unavailable", http.StatusServiceUnavailable)
		return
	}
	var req prefixRequest
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pfx, err := netx.ParsePrefixOrAddr(req.Prefix)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.deps.Whitelist.Add(r.Context(), pfx, req.Reason); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.deps.SyncWhitelistFn != nil {
		if syncErr := s.deps.SyncWhitelistFn(r.Context()); syncErr != nil {
			http.Error(w, syncErr.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (s *ControlServer) handleRemoveWhitelist(w http.ResponseWriter, r *http.Request) {
	if s.deps.Whitelist == nil {
		http.Error(w, "whitelist unavailable", http.StatusServiceUnavailable)
		return
	}
	var req prefixRequest
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pfx, err := netx.ParsePrefixOrAddr(req.Prefix)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var rmErr error
	if req.ConfirmAdmin {
		rmErr = s.deps.Whitelist.RemoveAdmin(r.Context(), pfx, true)
	} else {
		rmErr = s.deps.Whitelist.Remove(r.Context(), pfx)
	}
	if rmErr != nil {
		http.Error(w, rmErr.Error(), http.StatusBadRequest)
		return
	}
	if s.deps.SyncWhitelistFn != nil {
		if syncErr := s.deps.SyncWhitelistFn(r.Context()); syncErr != nil {
			http.Error(w, syncErr.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (s *ControlServer) handlePanic(w http.ResponseWriter, r *http.Request) {
	if s.deps.Coordinator == nil {
		http.Error(w, "response coordinator unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := s.deps.Coordinator.Panic(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *ControlServer) handleResume(w http.ResponseWriter, r *http.Request) {
	if s.deps.Coordinator == nil {
		http.Error(w, "response coordinator unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := s.deps.Coordinator.Resume(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *ControlServer) handleNotifyTest(w http.ResponseWriter, r *http.Request) {
	if s.deps.Notifier == nil {
		http.Error(w, "notifier unavailable", http.StatusServiceUnavailable)
		return
	}
	var req notifyTestRequest
	if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	channels := []notify.Channel{notify.ChannelCritical, notify.ChannelWarning, notify.ChannelInfo}
	if req.Channel != "" && req.Channel != "all" {
		ch, err := notify.ParseChannel(req.Channel)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		channels = []notify.Channel{ch}
	}

	results := make(map[string]string, len(channels))
	for _, ch := range channels {
		if err := s.deps.Notifier.Test(r.Context(), ch); err != nil {
			results[ch.String()] = "error: " + err.Error()
		} else {
			results[ch.String()] = "ok"
		}
	}
	s.writeJSON(r, w, map[string]any{"results": results})
}

func (s *ControlServer) handleUpdate(w http.ResponseWriter, r *http.Request) {
	if s.deps.UpdateFn == nil {
		http.Error(w, "self-updater unavailable", http.StatusServiceUnavailable)
		return
	}
	msg, err := s.deps.UpdateFn(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(r, w, map[string]string{"status": msg})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxControlBodyBytes))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func (s *ControlServer) writeJSON(r *http.Request, w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		s.log.WarnContext(r.Context(), "control response encode failed", "error", err)
	}
}
