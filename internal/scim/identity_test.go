package scim

import (
	"strings"
	"testing"

	"github.com/martinthommesen/openmsp/internal/id"
)

func TestTeamSlugs(t *testing.T) {
	const key = "423563bb-d2aa-49d5-aa8c-f12345678901"
	for _, label := range []string{key, key + strings.Repeat("-", 20) + "suffix", key[:23], "Site reliability", "PEOPLE_ops!!", "❤", strings.Repeat("a", 65)} {
		group := Identity{InternalEntityID: key, DisplayLabel: label}
		slug, alternative := group.TeamSlugs()
		if slug == alternative {
			t.Errorf("no distinct alternative for %q", label)
		}
		for _, val := range []string{slug, alternative} {
			if id.IsUUID(val) || val == "" || len(val) > 63 || val != strings.Trim(val, "-") {
				t.Errorf("group %q produced an invalid team slug %q", label, val)
			}
		}
	}
}
