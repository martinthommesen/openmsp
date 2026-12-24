package audit

import "slices"

// Page selects part of a tenant's contiguous, one-based ledger. Resolving the
// offset against the same snapshot as the rows avoids scanning skipped payloads.
type Page struct {
	FromSeq, ToSeq int64
	Offset         int64
	Limit          int
	Descending     bool
}

func (p Page) Bounds(head int64) (first, last, total int64) {
	first = max(1, p.FromSeq)
	last = head
	if p.ToSeq > 0 {
		last = min(last, p.ToSeq)
	}
	total = max(0, last-first+1)
	if p.Offset < 0 || p.Offset >= total {
		return 1, 0, total
	}
	limit := p.Limit
	if limit <= 0 {
		limit = 100
	}
	size := min(total-p.Offset, int64(min(limit, 500)))
	if p.Descending {
		last -= p.Offset
		first = last - (size - 1)
	} else {
		first += p.Offset
		last = first + (size - 1)
	}
	return first, last, total
}

func (l *Ledger) ListPage(tenantID string, page Page) ([]Entry, int64) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	chain := l.chains[tenantID]
	head := int64(len(chain))
	first, last, _ := page.Bounds(head)
	out := slices.Clone(chain[first-1 : last])
	if page.Descending {
		slices.Reverse(out)
	}
	return out, head
}
