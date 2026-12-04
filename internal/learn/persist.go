package learn

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"

	bolt "go.etcd.io/bbolt"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/store"
)

// Save snapshots all learned hierarchical baselines and bounded-LRU reputation
// records atomically into bbolt so learned knowledge survives daemon restarts.
func (e *StoreEngine) Save(ctx context.Context) error {
	if e.st == nil {
		return nil
	}

	e.mu.RLock()
	seriesSnap := make([]persistedSeries, 0, len(e.series))
	for k, ms := range e.series {
		seriesSnap = append(seriesSnap, ms.serialize(k))
	}
	e.mu.RUnlock()

	var repSnap []Reputation
	e.rep.Range(func(_ netip.Addr, r Reputation) bool {
		repSnap = append(repSnap, r)
		return true
	})

	return e.st.Update(ctx, func(tx *bolt.Tx) error {
		bBase := tx.Bucket([]byte(store.BucketBaselines))
		if bBase != nil {
			for i := range seriesSnap {
				ps := &seriesSnap[i]
				raw, err := json.Marshal(ps)
				if err != nil {
					return fmt.Errorf("marshal baseline %s/%s: %w", ps.ServiceID, ps.Metric, err)
				}
				key := fmt.Sprintf("%s|%d", ps.ServiceID, ps.Metric)
				if err := bBase.Put([]byte(key), raw); err != nil {
					return fmt.Errorf("store baseline %s: %w", key, err)
				}
			}
		}

		bRep := tx.Bucket([]byte(store.BucketReputation))
		if bRep != nil {
			for _, r := range repSnap {
				raw, err := json.Marshal(r)
				if err != nil {
					return fmt.Errorf("marshal reputation %s: %w", r.IP, err)
				}
				if err := bRep.Put([]byte(r.IP.String()), raw); err != nil {
					return fmt.Errorf("store reputation %s: %w", r.IP, err)
				}
			}
		}
		return nil
	})
}

// Load restores persisted hierarchical baselines and reputations from bbolt.
func (e *StoreEngine) Load(ctx context.Context) error {
	if e.st == nil {
		return nil
	}

	return e.st.View(ctx, func(tx *bolt.Tx) error {
		if err := e.loadBaselinesTx(tx); err != nil {
			return err
		}
		return e.loadReputationTx(tx)
	})
}

func (e *StoreEngine) loadBaselinesTx(tx *bolt.Tx) error {
	b := tx.Bucket([]byte(store.BucketBaselines))
	if b == nil {
		return nil
	}
	return b.ForEach(func(_, v []byte) error {
		var ps persistedSeries
		if err := json.Unmarshal(v, &ps); err != nil {
			return fmt.Errorf("unmarshal baseline: %w", err)
		}
		ms, err := seriesFromPersisted(&ps)
		if err != nil {
			return err
		}
		e.mu.Lock()
		e.series[seriesKey{serviceID: ps.ServiceID, metric: ps.Metric}] = ms
		e.mu.Unlock()
		return nil
	})
}

func (e *StoreEngine) loadReputationTx(tx *bolt.Tx) error {
	b := tx.Bucket([]byte(store.BucketReputation))
	if b == nil {
		return nil
	}
	return b.ForEach(func(_, v []byte) error {
		var r Reputation
		if err := json.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("unmarshal reputation: %w", err)
		}
		r.IP = netx.NormalizeAddr(r.IP)
		if !r.IP.IsValid() {
			return nil
		}
		e.rep.Put(r.IP, r)
		return nil
	})
}
