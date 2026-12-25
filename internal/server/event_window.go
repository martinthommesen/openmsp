package server

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Include one lookahead row to detect another page without counting it.
func cursorBounds(page *v1.PageRequest) (offset, limit int, err error) {
	if page.GetPageSize() < 0 || page.GetOffset() < 0 {
		return 0, 0, errors.New("invalid page size or offset")
	}
	if page.GetPageToken() != "" && page.GetOffset() != 0 {
		return 0, 0, errors.New("cannot combine page token and offset")
	}
	size := int(min(page.GetPageSize(), 500))
	if size == 0 {
		size = 100
	}
	return int(page.GetOffset()), size + 1, nil
}

// Seek from the final returned (time, ID) pair so newer events cannot move the next page.
func eventWindow(page *v1.PageRequest) (postgres.EventWindow, error) {
	offset, limit, err := cursorBounds(page)
	if err != nil {
		return postgres.EventWindow{}, err
	}
	w := postgres.EventWindow{Offset: offset, Limit: limit, IncludeTotal: page.GetIncludeTotalCount()}
	if token := page.GetPageToken(); token != "" {
		raw, err := base64.RawURLEncoding.DecodeString(token)
		stamp, key, ok := strings.Cut(string(raw), "|")
		before, tErr := time.Parse(time.RFC3339Nano, stamp)
		if err != nil || !ok || tErr != nil || !id.IsUUID(key) {
			return w, errors.New("invalid event page token")
		}
		w.Before, w.BeforeID = &before, strings.ToLower(key)
	}
	return w, nil
}

type timedEvent interface {
	proto.Message
	GetId() string
}

// The caller supplies a private slice of visible events and holds the
// state lock. Only copy the results that can leave this page.
func memoryEvents[T timedEvent](rows []T, w postgres.EventWindow, at func(T) *timestamppb.Timestamp) ([]T, int64) {
	var total int64
	if w.IncludeTotal {
		total = int64(len(rows))
	}
	if w.Before != nil {
		rows = slices.DeleteFunc(rows, func(row T) bool {
			t := at(row).AsTime()
			return t.After(*w.Before) || t.Equal(*w.Before) && row.GetId() >= w.BeforeID
		})
	}
	slices.SortFunc(rows, func(a, b T) int {
		if d := at(b).AsTime().Compare(at(a).AsTime()); d != 0 {
			return d
		}
		return strings.Compare(b.GetId(), a.GetId())
	})
	rows = rows[min(w.Offset, len(rows)):]
	return CloneSlice(rows[:min(len(rows), w.Limit)]), total
}

func eventPage[T timedEvent](rows []T, w postgres.EventWindow, total int64, at func(T) *timestamppb.Timestamp) ([]T, *v1.PageResponse) {
	page := &v1.PageResponse{TotalCount: total}
	if len(rows) == w.Limit {
		rows = rows[:w.Limit-1]
		last := rows[len(rows)-1]
		cursor := at(last).AsTime().Format(time.RFC3339Nano) + "|" + last.GetId()
		page.NextPageToken = base64.RawURLEncoding.EncodeToString([]byte(cursor))
	}
	return rows, page
}
