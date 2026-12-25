package postgres

import (
	"time"

	"github.com/jackc/pgx/v5"
)

// EventWindow selects events in descending (timestamp, ID) order. Limit
// includes a lookahead row when paginating. Zero requests an unbounded read.
type EventWindow struct {
	Before        *time.Time
	BeforeID      string
	Offset, Limit int
	IncludeTotal  bool
}

func (w EventWindow) readOptions() pgx.TxOptions {
	return snapshotReadOptions(w.IncludeTotal)
}

// Related reads such as a count and its page must see the same writes.
func snapshotReadOptions(multipleReads bool) pgx.TxOptions {
	opts := pgx.TxOptions{AccessMode: pgx.ReadOnly}
	if multipleReads {
		opts.IsoLevel = pgx.RepeatableRead
	}
	return opts
}
