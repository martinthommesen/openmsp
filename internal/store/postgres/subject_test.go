package postgres

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/subject"
)

var errUnavailable = errors.New("key service unavailable")

type offlineKeyService struct{ kms.Provider }

func (o offlineKeyService) UnwrapSubjectDEK(context.Context, string, string, string) ([]byte, error) {
	return nil, errUnavailable
}
func TestSubjectRegistrationPreservesActiveKey(t *testing.T) {
	db, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	pid := id.NewV7()
	save := func(name string) error {
		_, err := db.RegisterSubject(ctx, sess, tenant, subject.Registration{ID: pid, ExternalID: "idp:1", EmailHMAC: "h1", DisplayName: name, Email: "case@example.test"})
		return err
	}
	if err := save("Original"); err != nil {
		t.Fatal(err)
	}
	online := db.KMS
	db.KMS = offlineKeyService{online}
	if err := save("Replacement"); !errors.Is(err, errUnavailable) {
		t.Errorf("registration continued after the key service failed: %v", err)
	}
	db.KMS = online
	if got, err := db.ResolveSubject(ctx, sess, tenant, pid); err != nil || got.DisplayName != "Original" {
		t.Fatalf("stored profile was lost: %v", err)
	}
}

func TestConcurrentSubjectRegistration(t *testing.T) {
	db, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	pid := id.NewV7()
	ready := make(chan struct{})
	failures := make(chan error, 10)
	var wg sync.WaitGroup
	for n := range cap(failures) {
		wg.Go(func() {
			<-ready
			_, err := db.RegisterSubject(ctx, sess, tenant, subject.Registration{ID: pid, ExternalID: "idp:1", EmailHMAC: "h1", DisplayName: fmt.Sprintf("User %d", n), Email: "name@example.org"})
			failures <- err
		})
	}
	close(ready)
	wg.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			t.Error(err)
		}
	}
	got, err := db.ResolveSubject(ctx, sess, tenant, pid)
	if err != nil || got.IsShredded || got.Email != "name@example.org" {
		t.Fatalf("concurrent registration left an unreadable profile: %v", err)
	}
}
