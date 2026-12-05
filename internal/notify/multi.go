package notify

import (
	"context"
	"errors"
	"strings"
)

// MultiNotifier fans out operational alerts to multiple configured Notifier
// backends (e.g. Discord Components V2 + Telegram Bot + generic JSON Webhook).
type MultiNotifier struct {
	sinks []Notifier
}

// NewMulti constructs a MultiNotifier from non-nil sinks.
// If only one sink is provided, returns it directly to avoid wrapper overhead.
func NewMulti(sinks ...Notifier) Notifier {
	active := make([]Notifier, 0, len(sinks))
	for _, s := range sinks {
		if s != nil {
			active = append(active, s)
		}
	}
	if len(active) == 1 {
		return active[0]
	}
	return &MultiNotifier{sinks: active}
}

// Name returns a comma-joined list of configured backend names.
func (m *MultiNotifier) Name() string {
	if len(m.sinks) == 0 {
		return "none"
	}
	names := make([]string, 0, len(m.sinks))
	for _, s := range m.sinks {
		names = append(names, s.Name())
	}
	return strings.Join(names, "+")
}

// Send delivers event to every configured sink and aggregates any errors.
func (m *MultiNotifier) Send(ctx context.Context, event Event) error {
	var errs []error
	for _, s := range m.sinks {
		if err := s.Send(ctx, event); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Test sends a connectivity test alert to every configured sink.
func (m *MultiNotifier) Test(ctx context.Context, channel Channel) error {
	var errs []error
	for _, s := range m.sinks {
		if err := s.Test(ctx, channel); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
