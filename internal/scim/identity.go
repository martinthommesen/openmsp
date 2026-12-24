// Package scim defines the directory identity shared by the SCIM endpoints and storage.
package scim

import (
	"regexp"
	"strings"
	"time"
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
	if len(lower) < 3 {
		short := strings.ReplaceAll(fallbackID, "-", "")
		if len(short) > 12 {
			short = short[:12]
		}
		lower = "scim-grp-" + strings.ToLower(short)
	}
	if len(lower) > 56 {
		lower = strings.Trim(lower[:56], "-")
	}
	shortID := strings.ReplaceAll(strings.ToLower(fallbackID), "-", "")
	return lower, lower + "-" + shortID[:min(len(shortID), 6)]
}
