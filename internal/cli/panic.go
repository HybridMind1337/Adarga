package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/respond"
	"github.com/hybridmind1337/adarga/internal/store"
)

func newPanicCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	var dbPath string

	cmd := &cobra.Command{
		Use:   "panic",
		Short: "Immediately remove ALL Adarga-owned firewall rules and disable protection until 'adarga resume'",
		RunE: func(cmd *cobra.Command, _ []string) error {
			err := getClient().doJSON(cmd.Context(), http.MethodPost, "/v1/panic", nil, nil)
			if err == nil {
				_, writeErr := fmt.Fprintln(out, "panic complete: all Adarga-owned firewall rules flushed and protection disabled until 'adarga resume'")
				return writeErr
			}

			// Safety Invariant #5: panic must still work offline if the daemon is dead.
			if !errors.Is(err, ErrDaemonUnavailable) {
				return err
			}

			flushed, flushErr := flushBackendsDirectly(cmd.Context())
			if flushErr != nil {
				return fmt.Errorf("offline panic flush failed: %w", flushErr)
			}

			persisted := persistOfflinePanicState(cmd.Context(), dbPath)
			_, writeErr := fmt.Fprintf(out, "offline panic complete: flushed %d backend(s) directly (persistent disabled flag saved=%t)\n", flushed, persisted)
			return writeErr
		},
	}

	cmd.Flags().StringVar(&dbPath, "db", defaults.DefaultStorePath, "bbolt store path for persisting disabled flag during offline panic")
	return cmd
}

func newResumeCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "resume",
		Short: "Re-enable Adarga protection after an emergency panic",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := getClient().doJSON(cmd.Context(), http.MethodPost, "/v1/resume", nil, nil); err != nil {
				return err
			}
			_, writeErr := fmt.Fprintln(out, "resume complete: Adarga protection re-enabled")
			return writeErr
		},
	}
}

func flushBackendsDirectly(ctx context.Context) (int, error) {
	var (
		flushed int
		errs    []error
	)

	for _, b := range firewall.NewBackends() {
		ok, err := b.Available(ctx)
		if err != nil || !ok {
			continue
		}
		if flushErr := b.FlushOwned(ctx); flushErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", b.Name(), flushErr))
			continue
		}
		flushed++
	}

	return flushed, errors.Join(errs...)
}

func persistOfflinePanicState(ctx context.Context, dbPath string) bool {
	if dbPath == "" {
		return false
	}
	if _, err := os.Stat(dbPath); err != nil {
		return false
	}
	st, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		return false
	}
	defer func() { _ = st.Close() }()

	return respond.PersistPanicDisabled(ctx, st, time.Now().UTC(), "offline emergency panic executed", "operator-offline") == nil
}
