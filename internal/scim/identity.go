// Package scim defines the directory identity shared by the SCIM endpoints and storage.
package scim

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
)

type Identity struct {
	ID               string
	TenantID         string
	ResourceKind     string // "User" | "Group"
	ScimExternalID   string
	InternalEntityID string
	DisplayLabel     string
	Active           bool
	MemberIDs        []string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

var teamSlugSanitizeRe = regexp.MustCompile(`[^a-z0-9-]+`)

// TeamSlugs returns a name for the mirrored team and a stable alternative
// when an independently managed team already owns that name.
func (i Identity) TeamSlugs() (string, string) {
	displayName, fallbackID := i.DisplayLabel, i.InternalEntityID
	lower := strings.ToLower(strings.TrimSpace(displayName))
	lower = strings.ReplaceAll(lower, "_", "-")
	lower = strings.ReplaceAll(lower, " ", "-")
	lower = teamSlugSanitizeRe.ReplaceAllString(lower, "-")
	lower = strings.Trim(lower, "-")
	// UUIDv7 identifiers issued together share a timestamp prefix.
	suffix := strings.ReplaceAll(strings.ToLower(fallbackID), "-", "")
	suffix = suffix[max(0, len(suffix)-12):]
	lower = strings.TrimRight(lower[:min(len(lower), 56)], "-")
	if len(lower) < 3 || id.IsUUID(lower) {
		lower = "scim-grp-" + suffix
	}
	alternative := strings.TrimRight(lower[:min(len(lower), 50)], "-") + "-" + suffix
	if id.IsUUID(alternative) {
		alternative = "scim-grp-" + suffix
	}
	return lower, alternative
}

// A user DELETE removes only the directory link. Erasure also works for
// profiles with no User link, and must still clean up group membership.
type Withdrawal struct {
	RemoveUser bool
	Reviewed   *Identity
}

var ErrUnknownMember = errors.New("each member must be a provisioned SCIM user in this tenant")

func MemberIDs(raw []string) ([]string, error) {
	ids := make([]string, 0, len(raw))
	for _, v := range raw {
		userID := strings.ToLower(strings.TrimSpace(v))
		if !id.IsUUID(userID) {
			return nil, ErrUnknownMember
		}
		ids = append(ids, userID)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func ActiveMembers(ids []string, active map[string]bool) ([]string, error) {
	kept := make([]string, 0, len(ids))
	for _, member := range ids {
		current, exists := active[member]
		if !exists {
			return nil, ErrUnknownMember
		}
		if current {
			kept = append(kept, member)
		}
	}
	return kept, nil
}
