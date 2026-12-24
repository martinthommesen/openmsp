package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Observe contention on the transaction itself, even when both commands
// are slow to start. The second command must remain pending until commit.
func waitForBlockedCommand(ctx context.Context, tx pgx.Tx, outcome <-chan error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		var waiting bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))").Scan(&waiting); err != nil {
			return err
		}
		if waiting {
			return nil
		}
		select {
		case err := <-outcome:
			return fmt.Errorf("second command completed before blocking on the transaction: %v", err)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}
