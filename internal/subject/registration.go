// Package subject describes how the directory and vault identify a person.
package subject

import (
	"errors"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
)

var (
	ErrIdentityConflict = errors.New("the email or external ID belongs to a different subject")
	ErrErased           = errors.New("the subject was erased and cannot be reactivated")
)

type Registration struct {
	ID          string
	ExternalID  string
	EmailHMAC   string
	DisplayName string
	Email       string
	Guest       bool
	HoldUntil   *time.Time
}

// Subject IDs supplied by a directory update are authoritative. Only an
// email-only registration may adopt a pseudonym from a blind-index match.
func (r Registration) CandidateID() string {
	if r.ID != "" {
		return id.CanonicalOrV5("actor", r.ID)
	}
	if r.ExternalID != "" {
		return id.CanonicalOrV5("actor", r.ExternalID)
	}
	return id.NewV7()
}

func (r Registration) CheckMatch(existingID, existingExternalID string, erased bool) error {
	if erased {
		return ErrErased
	}
	if r.ID != "" && id.CanonicalOrV5("actor", r.ID) != existingID {
		return ErrIdentityConflict
	}
	if r.ID == "" && r.ExternalID != "" && r.ExternalID != existingExternalID && id.CanonicalOrV5("actor", r.ExternalID) != existingID {
		return ErrIdentityConflict
	}
	return nil
}
