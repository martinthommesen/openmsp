package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/subject"
	"github.com/martinthommesen/openmsp/internal/tenancy"
)

type countingTenantKeys struct {
	kms.Provider
	calls int
}

func (c *countingTenantKeys) EnsureTenantKEK(ctx context.Context, tenant string) error {
	c.calls++
	return c.Provider.EnsureTenantKEK(ctx, tenant)
}

func TestTenantRetirementBlocksRepeatKeyCreation(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	row, err := st.GetTenant(ctx, sess, tenant)
	if err != nil {
		t.Fatal(err)
	}
	keys := &countingTenantKeys{Provider: st.KMS}
	st.KMS = keys
	if err := st.EnsureTenantIfMissing(ctx, sess, row); err != nil {
		t.Fatal(err)
	}
	if err := st.BeginTenantOffboarding(ctx, sess, tenant, row.Version, true); err != nil {
		t.Fatal(err)
	}
	retired := func() {
		t.Helper()
		if err := st.EnsureTenantIfMissing(ctx, sess, row); !errors.Is(err, tenancy.ErrDirectoryClosed) {
			t.Fatalf("expected a closed directory, got %v", err)
		}
		if keys.calls != 0 {
			t.Fatalf("requested a key for an existing tenant %d times", keys.calls)
		}
	}
	retired()
	if err := st.CompleteTenantShred(ctx, sess, tenant, func(context.Context, string, []string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	retired()
}

func TestTenantRetirementSerializesWithNewHolds(t *testing.T) {
	for range 6 {
		st, _, tenant, _, sess := openHardeningTestStore(t)
		ctx := t.Context()
		row, err := st.GetTenant(ctx, sess, tenant)
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		enrolled, retired := make(chan error, 1), make(chan error, 1)
		go func() {
			<-start
			until := time.Now().Add(time.Hour)
			_, err := st.RegisterSubject(ctx, sess, tenant, subject.Registration{ID: id.NewV7(), HoldUntil: &until})
			enrolled <- err
		}()
		go func() {
			<-start
			retired <- st.BeginTenantOffboarding(ctx, sess, tenant, row.Version, true)
		}()
		close(start)
		registration, retirement := <-enrolled, <-retired
		if registration == nil && errors.Is(retirement, tenancy.ErrForensicHold) {
			continue
		}
		if retirement == nil && errors.Is(registration, tenancy.ErrDirectoryClosed) {
			continue
		}
		t.Fatalf("enrollment with hold and destructive retirement must exclude each other: %v / %v", registration, retirement)
	}
}
