package audit

import (
	"math"
	"testing"
)

func TestLedgerPages(t *testing.T) {
	l := Ledger{chains: map[string][]Entry{"north": make([]Entry, 10005)}}
	for i := range l.chains["north"] {
		l.chains["north"][i].TenantSeq = int64(i) + 1
	}
	for _, tc := range []struct {
		page               Page
		first, last, total int64
	}{
		{Page{Descending: true}, 10005, 9906, 10005},
		{Page{Descending: true, FromSeq: 3, ToSeq: 106, Offset: 100}, 6, 3, 104},
		{Page{Limit: 1000}, 1, 500, 10005},
		{Page{FromSeq: 10005, ToSeq: 11005}, 10005, 10005, 1},
		{Page{Offset: math.MaxInt64}, 0, 0, 10005},
		{Page{FromSeq: 10006}, 0, 0, 0},
	} {
		rows, head := l.ListPage("north", tc.page)
		_, _, total := tc.page.Bounds(head)
		if head != 10005 || total != tc.total {
			t.Fatalf("%+v head %d total %d", tc.page, head, total)
		}
		if tc.first == 0 {
			if len(rows) != 0 {
				t.Fatal("expected empty window")
			}
			continue
		}
		if int64(len(rows)) != max(tc.last, tc.first)-min(tc.first, tc.last)+1 || rows[0].TenantSeq != tc.first || rows[len(rows)-1].TenantSeq != tc.last {
			t.Fatalf("%+v: unexpected window of %d rows", tc.page, len(rows))
		}
	}
}
