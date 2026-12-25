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
	return pageReadOptions(w.IncludeTotal)
}

// The optional count and the rows must see the same inserts.
func pageReadOptions(includeTotal bool) pgx.TxOptions {
	opts := pgx.TxOptions{AccessMode: pgx.ReadOnly}
	if includeTotal {
		opts.IsoLevel = pgx.RepeatableRead
	}
	return opts
}
