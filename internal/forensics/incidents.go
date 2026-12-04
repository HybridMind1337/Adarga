package forensics

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	bolt "go.etcd.io/bbolt"

	"github.com/hybridmind1337/adarga/internal/incident"
	"github.com/hybridmind1337/adarga/internal/store"
)

// IncidentRepository persists and queries forensic incident timelines (including
// TTD/TTM metrics and associated PCAP capture paths) in store.BucketIncidents.
type IncidentRepository struct {
	store *store.Store
}

// Record wraps an Incident with its optional forensic PCAP dump path.
type Record struct {
	Incident incident.Incident `json:"incident"`
	PCAPPath string            `json:"pcap_path,omitempty"`
}

// NewIncidentRepository constructs a bbolt-backed IncidentRepository.
func NewIncidentRepository(st *store.Store) *IncidentRepository {
	return &IncidentRepository{store: st}
}

// Save upserts rec under rec.Incident.ID in store.BucketIncidents.
func (r *IncidentRepository) Save(ctx context.Context, rec Record) error {
	if r == nil || r.store == nil {
		return nil
	}
	if rec.Incident.ID == "" {
		return fmt.Errorf("forensics: incident ID must not be empty")
	}
	return r.store.PutJSON(ctx, store.BucketIncidents, rec.Incident.ID, rec)
}

// Get retrieves a single persisted incident record by ID.
func (r *IncidentRepository) Get(ctx context.Context, id string) (Record, error) {
	var rec Record
	if err := r.store.GetJSON(ctx, store.BucketIncidents, id, &rec); err != nil {
		return Record{}, err
	}
	return rec, nil
}

// List returns persisted incident records sorted newest-first (capped by limit if > 0).
func (r *IncidentRepository) List(ctx context.Context, limit int) ([]Record, error) {
	if r == nil || r.store == nil {
		return nil, nil
	}
	var out []Record
	err := r.store.View(ctx, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(store.BucketIncidents))
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var rec Record
			if unmarshalErr := json.Unmarshal(v, &rec); unmarshalErr != nil {
				return fmt.Errorf("unmarshal incident record: %w", unmarshalErr)
			}
			out = append(out, rec)
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("list incidents: %w", err)
	}
	slices.SortFunc(out, func(a, b Record) int {
		return b.Incident.OpenedAt.Compare(a.Incident.OpenedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
