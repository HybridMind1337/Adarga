//go:build linux

package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"sync"

	"github.com/coreos/go-iptables/iptables"
	"github.com/vishvananda/netlink"
)

const (
	iptTableRaw       = "raw"
	iptTableFilter    = "filter"
	iptChainRawIn     = "ADARGA_RAW_IN"
	iptChainFwdOut    = "ADARGA_FWD_OUT"
	iptChainOut       = "ADARGA_OUT"
	iptChainSynIn     = "ADARGA_SYNPROXY_IN"
	iptChainSynFwd    = "ADARGA_SYNPROXY_FWD"
	ipsetAllowV4      = "adarga_allow_v4"
	ipsetAllowV6      = "adarga_allow_v6"
	ipsetAllowV4Tmp   = "adarga_allow_v4_tmp"
	ipsetAllowV6Tmp   = "adarga_allow_v6_tmp"
	ipsetInV4         = "adarga_in_v4"
	ipsetInV6         = "adarga_in_v6"
	ipsetOutV4        = "adarga_out_v4"
	ipsetOutV6        = "adarga_out_v6"
	ipsetDefTTL       = uint32(900)
	ipsetMaxElems     = uint32(131072)
	iptSynProxyMSS    = "1460"
	iptSynProxyWScale = "7"
)

func init() {
	Register(func() Backend {
		return newIPTablesBackend()
	})
}

type iptablesBackend struct {
	mu        sync.Mutex
	ipt4      *iptables.IPTables
	ipt6      *iptables.IPTables
	rules     map[string]Rule
	whitelist []netip.Prefix
}

func newIPTablesBackend() *iptablesBackend {
	return &iptablesBackend{
		rules: make(map[string]Rule),
	}
}

func (b *iptablesBackend) Name() string { return "iptables+ipset" }

// Available checks both iptables binary and real kernel ip_set support via netlink
// (zero silent fallback to non-expiring iptables rules).
func (b *iptablesBackend) Available(_ context.Context) (bool, error) {
	if _, err := exec.LookPath("iptables"); err != nil {
		return false, fmt.Errorf("iptables binary not found: %w", err)
	}
	probeName := "adarga_fw_probe"
	ttl := uint32(5) //nolint:mnd // 5-second temporary probe set.
	if err := netlink.IpsetCreate(probeName, "hash:net", netlink.IpsetCreateOptions{
		Timeout: &ttl,
		Replace: true,
	}); err != nil {
		return false, fmt.Errorf("kernel ip_set unavailable: %w", err)
	}
	_ = netlink.IpsetDestroy(probeName) //nolint:errcheck // Best-effort cleanup of 5s temp probe set.
	return true, nil
}

// EnsureBase initializes Adarga ipsets (allow + timed drop) and hooks:
//   - raw PREROUTING -> ADARGA_RAW_IN (pre-DNAT ingress for host + containers)
//   - filter FORWARD -> ADARGA_FWD_OUT (container egress)
//   - filter OUTPUT  -> ADARGA_OUT (host egress)
//   - filter INPUT/FORWARD -> ADARGA_SYNPROXY_IN / ADARGA_SYNPROXY_FWD
func (b *iptablesBackend) EnsureBase(_ context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	var err error
	b.ipt4, err = iptables.NewWithProtocol(iptables.ProtocolIPv4)
	if err != nil {
		return fmt.Errorf("init iptables v4: %w", err)
	}
	if ipt6, v6Err := iptables.NewWithProtocol(iptables.ProtocolIPv6); v6Err == nil {
		b.ipt6 = ipt6
	}

	if err := ensureIPSets(b.ipt6 != nil); err != nil {
		return err
	}
	if err := ensureIPTablesChains(b.ipt4, ipsetAllowV4, ipsetInV4, ipsetOutV4); err != nil {
		return err
	}
	if b.ipt6 != nil {
		if err := ensureIPTablesChains(b.ipt6, ipsetAllowV6, ipsetInV6, ipsetOutV6); err != nil {
			return err
		}
	}

	return nil
}

// SyncWhitelist atomically swaps adarga_allow_v4 and adarga_allow_v6 ipsets
// so there is never an unprotected window while updating kernel allow sets.
func (b *iptablesBackend) SyncWhitelist(_ context.Context, prefixes []netip.Prefix) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.whitelist = append(b.whitelist[:0], prefixes...)
	if b.ipt4 == nil {
		return nil
	}

	if err := swapAllowIPSet(ipsetAllowV4, ipsetAllowV4Tmp, unixAFInet, prefixes, true); err != nil {
		return err
	}
	if b.ipt6 != nil {
		if err := swapAllowIPSet(ipsetAllowV6, ipsetAllowV6Tmp, unixAFInet6, prefixes, false); err != nil {
			return err
		}
	}
	return nil
}

func (b *iptablesBackend) Reconcile(ctx context.Context, desired []Rule) error {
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

func (b *iptablesBackend) Apply(_ context.Context, rule Rule) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.ipt4 == nil {
		return errors.New("iptables: EnsureBase must be called before Apply")
	}

	switch rule.Action {
	case ActionDrop:
		if err := applyIPSetDrop(rule); err != nil {
			return err
		}
	case ActionRateLimit:
		if err := b.applyIPTablesRateLimit(rule); err != nil {
			return err
		}
	case ActionSynProxy:
		if err := b.applyIPTablesSynProxy(rule); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: %v", ErrInvalidRule, rule.Action)
	}

	b.rules[rule.ID] = rule
	return nil
}

func (b *iptablesBackend) Remove(_ context.Context, ruleID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	rule, ok := b.rules[ruleID]
	if !ok {
		return nil
	}

	switch rule.Action {
	case ActionDrop:
		setName := ipsetNameFor(rule)
		entry := prefixToIPSetEntry(rule.Prefix, 0)
		if err := netlink.IpsetDel(setName, entry); err != nil {
			return fmt.Errorf("ipset del %s from %s: %w", rule.Prefix, setName, err)
		}
	case ActionRateLimit:
		b.removeIPTablesRateLimit(rule)
	case ActionSynProxy:
		b.removeIPTablesSynProxy(rule)
	}

	delete(b.rules, ruleID)
	return nil
}

func (b *iptablesBackend) List(_ context.Context) ([]Rule, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	out := make([]Rule, 0, len(b.rules))
	for _, r := range b.rules {
		out = append(out, r)
	}
	return out, nil
}

// FlushOwned removes ONLY Adarga jump rules, ADARGA_* chains, and adarga_* ipsets
// across raw and filter tables — foreign rules and Docker chains are never modified.
func (b *iptablesBackend) FlushOwned(_ context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.ipt4 == nil {
		if ipt4, err := iptables.NewWithProtocol(iptables.ProtocolIPv4); err == nil {
			b.ipt4 = ipt4
		}
	}
	if b.ipt6 == nil {
		if ipt6, err := iptables.NewWithProtocol(iptables.ProtocolIPv6); err == nil {
			b.ipt6 = ipt6
		}
	}

	for _, ipt := range []*iptables.IPTables{b.ipt4, b.ipt6} {
		if ipt == nil {
			continue
		}
		_ = ipt.DeleteIfExists(iptTableRaw, "PREROUTING", "-j", iptChainRawIn)  //nolint:errcheck // Best-effort panic cleanup.
		_ = ipt.ClearAndDeleteChain(iptTableRaw, iptChainRawIn)                 //nolint:errcheck // Best-effort panic cleanup.
		_ = ipt.DeleteIfExists(iptTableFilter, "FORWARD", "-j", iptChainFwdOut) //nolint:errcheck // Best-effort panic cleanup.
		_ = ipt.DeleteIfExists(iptTableFilter, "FORWARD", "-j", iptChainSynFwd) //nolint:errcheck // Best-effort panic cleanup.
		_ = ipt.DeleteIfExists(iptTableFilter, "INPUT", "-j", iptChainSynIn)    //nolint:errcheck // Best-effort panic cleanup.
		_ = ipt.DeleteIfExists(iptTableFilter, "OUTPUT", "-j", iptChainOut)     //nolint:errcheck // Best-effort panic cleanup.
		_ = ipt.ClearAndDeleteChain(iptTableFilter, iptChainFwdOut)             //nolint:errcheck // Best-effort panic cleanup.
		_ = ipt.ClearAndDeleteChain(iptTableFilter, iptChainSynFwd)             //nolint:errcheck // Best-effort panic cleanup.
		_ = ipt.ClearAndDeleteChain(iptTableFilter, iptChainSynIn)              //nolint:errcheck // Best-effort panic cleanup.
		_ = ipt.ClearAndDeleteChain(iptTableFilter, iptChainOut)                //nolint:errcheck // Best-effort panic cleanup.
	}

	for _, setName := range []string{
		ipsetAllowV4, ipsetAllowV6, ipsetAllowV4Tmp, ipsetAllowV6Tmp,
		ipsetInV4, ipsetInV6, ipsetOutV4, ipsetOutV6,
	} {
		_ = netlink.IpsetDestroy(setName) //nolint:errcheck // Set may not exist yet.
	}

	clear(b.rules)
	return nil
}

func (b *iptablesBackend) Close() error { return nil }
