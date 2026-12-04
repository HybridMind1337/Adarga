//go:build linux

package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func init() {
	Register(func() Backend {
		return newNFTablesBackend()
	})
}

type nftablesBackend struct {
	mu           sync.Mutex
	table        *nftables.Table
	preroutingCh *nftables.Chain
	outputCh     *nftables.Chain
	forwardOutCh *nftables.Chain
	synproxyInCh *nftables.Chain
	synproxyFwCh *nftables.Chain
	sets         map[string]*nftables.Set
	rules        map[string]Rule
	whitelist    []netip.Prefix
}

func newNFTablesBackend() *nftablesBackend {
	return &nftablesBackend{
		sets:  make(map[string]*nftables.Set),
		rules: make(map[string]Rule),
	}
}

func (b *nftablesBackend) Name() string { return "nftables" }

func (b *nftablesBackend) Available(_ context.Context) (bool, error) {
	conn, err := nftables.New()
	if err != nil {
		return false, fmt.Errorf("open nftables netlink: %w", err)
	}
	if _, listErr := conn.ListTables(); listErr != nil {
		return false, fmt.Errorf("list nftables tables: %w", listErr)
	}
	return true, nil
}

// EnsureBase creates table "inet adarga" with:
//   - adarga_prerouting (prerouting, priority raw -300): pre-DNAT ingress filtering
//     covering both host services and DNAT'd Docker/Pterodactyl containers.
//   - adarga_output (output, priority filter 0): host egress filtering.
//   - adarga_forward_out (forward, priority filter 0): container egress filtering.
//   - adarga_synproxy_in / adarga_synproxy_fwd (input/forward, priority filter 0):
//     two-stage TCP SYNPROXY for host and container ports.
//
// Kernel allow sets (adarga_allow_v4/v6) are placed as ACCEPT rules at the VERY TOP
// of every Adarga chain so whitelisted traffic never reaches drop, rate-limit, or synproxy.
func (b *nftablesBackend) EnsureBase(_ context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables netlink: %w", err)
	}

	b.table = conn.AddTable(&nftables.Table{
		Name:   nftTableName,
		Family: nftables.TableFamilyINet,
	})
	b.addBaseChainsLocked(conn)

	if err := b.setupSetsAndBaseRulesLocked(conn); err != nil {
		return err
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush nftables base table: %w", err)
	}
	return nil
}

func (b *nftablesBackend) addBaseChainsLocked(conn *nftables.Conn) {
	accept := nftables.ChainPolicyAccept
	b.preroutingCh = conn.AddChain(&nftables.Chain{
		Name:     nftChainPrerouting,
		Table:    b.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityRaw,
		Policy:   &accept,
	})
	b.outputCh = conn.AddChain(&nftables.Chain{
		Name:     nftChainOutput,
		Table:    b.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &accept,
	})
	b.forwardOutCh = conn.AddChain(&nftables.Chain{
		Name:     nftChainForwardOut,
		Table:    b.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &accept,
	})
	b.synproxyInCh = conn.AddChain(&nftables.Chain{
		Name:     nftChainSynProxyIn,
		Table:    b.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &accept,
	})
	b.synproxyFwCh = conn.AddChain(&nftables.Chain{
		Name:     nftChainSynProxyFwd,
		Table:    b.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &accept,
	})
}

// SyncWhitelist atomically refreshes kernel allow sets adarga_allow_v4 and adarga_allow_v6.
func (b *nftablesBackend) SyncWhitelist(_ context.Context, prefixes []netip.Prefix) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.whitelist = append(b.whitelist[:0], prefixes...)
	if b.table == nil {
		return nil
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables netlink for whitelist sync: %w", err)
	}
	if err := b.syncAllowSetLocked(conn, b.sets[nftSetAllowV4], prefixes, true); err != nil {
		return err
	}
	if err := b.syncAllowSetLocked(conn, b.sets[nftSetAllowV6], prefixes, false); err != nil {
		return err
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush nftables whitelist sets: %w", err)
	}
	return nil
}

func (b *nftablesBackend) Reconcile(ctx context.Context, desired []Rule) error {
	if err := b.FlushOwned(ctx); err != nil {
		return err
	}
	if err := b.EnsureBase(ctx); err != nil {
		return err
	}
	if len(b.whitelist) > 0 {
		if err := b.SyncWhitelist(ctx, b.whitelist); err != nil {
			return err
		}
	}
	for _, r := range desired {
		if err := b.Apply(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

func (b *nftablesBackend) Apply(_ context.Context, rule Rule) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.table == nil {
		return errors.New("nftables: EnsureBase must be called before Apply")
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables netlink: %w", err)
	}

	switch rule.Action {
	case ActionDrop:
		if err := b.applyDropLocked(conn, rule); err != nil {
			return err
		}
	case ActionRateLimit:
		b.applyRateLimitLocked(conn, rule)
	case ActionSynProxy:
		b.applySynProxyLocked(conn, rule)
	default:
		return fmt.Errorf("%w: %v", ErrInvalidRule, rule.Action)
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush nftables rule %s: %w", rule.ID, err)
	}
	b.rules[rule.ID] = rule
	return nil
}

func (b *nftablesBackend) Remove(_ context.Context, ruleID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	rule, exists := b.rules[ruleID]
	if !exists || b.table == nil {
		return nil
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables netlink: %w", err)
	}

	if err := b.removeRuleLocked(conn, ruleID, rule); err != nil {
		return err
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush nftables remove %s: %w", ruleID, err)
	}
	delete(b.rules, ruleID)
	return nil
}

func (b *nftablesBackend) removeRuleLocked(conn *nftables.Conn, ruleID string, rule Rule) error {
	if rule.Action == ActionDrop {
		set := b.dropSetFor(rule)
		if set == nil {
			return nil
		}
		elems := prefixIntervalElements(rule.Prefix, 0)
		if err := conn.SetDeleteElements(set, elems); err != nil {
			return fmt.Errorf("delete nftables element %s: %w", rule.Prefix, err)
		}
		return nil
	}

	tag := nftUserDataPrefix + ruleID
	for _, ch := range b.chainsForRule(rule) {
		existing, err := conn.GetRules(b.table, ch)
		if err != nil {
			return fmt.Errorf("list nftables rules in %s: %w", ch.Name, err)
		}
		for _, nr := range existing {
			if string(nr.UserData) == tag {
				if delErr := conn.DelRule(nr); delErr != nil {
					return fmt.Errorf("delete nftables rule %s: %w", ruleID, delErr)
				}
			}
		}
	}
	return nil
}

func (b *nftablesBackend) List(_ context.Context) ([]Rule, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	out := make([]Rule, 0, len(b.rules))
	for _, r := range b.rules {
		out = append(out, r)
	}
	return out, nil
}

// FlushOwned deletes ONLY table "inet adarga" — foreign tables and Docker rules are never touched.
func (b *nftablesBackend) FlushOwned(_ context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables netlink: %w", err)
	}

	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("list inet nftables: %w", err)
	}
	for _, t := range tables {
		if t.Name == nftTableName {
			conn.DelTable(t)
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("delete adarga nftables table: %w", err)
	}

	b.table = nil
	b.preroutingCh = nil
	b.outputCh = nil
	b.forwardOutCh = nil
	b.synproxyInCh = nil
	b.synproxyFwCh = nil
	clear(b.sets)
	clear(b.rules)
	return nil
}

func (b *nftablesBackend) Close() error { return nil }

func (b *nftablesBackend) syncAllowSetLocked(conn *nftables.Conn, set *nftables.Set, prefixes []netip.Prefix, wantV4 bool) error {
	if set == nil {
		return nil
	}
	conn.FlushSet(set)
	ranges := coalescePrefixes(prefixes, wantV4)
	if len(ranges) == 0 {
		return nil
	}
	elems := rangesToSetElements(ranges, 0)
	if err := conn.SetAddElements(set, elems); err != nil {
		return fmt.Errorf("populate nftables set %s: %w", set.Name, err)
	}
	return nil
}

func addSetVerdictRule(
	conn *nftables.Conn,
	table *nftables.Table,
	ch *nftables.Chain,
	set *nftables.Set,
	nfproto byte,
	ipOffset uint32,
	ipLen uint32,
	verdict expr.VerdictKind,
	tag string,
) {
	conn.AddRule(&nftables.Rule{
		Table:    table,
		Chain:    ch,
		UserData: []byte(nftUserDataPrefix + tag),
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: ipOffset, Len: ipLen},
			&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
			&expr.Verdict{Kind: verdict},
		},
	})
}

var _ = unix.NFPROTO_IPV4
