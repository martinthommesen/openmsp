package blueprint

import (
	_ "embed"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// Generated from the SDK with pnpm catalog:gen.
//
//go:embed starters.json
var starters []byte

// Starters returns independent records for a new provider. The caller can pin
// timestamps and other storage metadata without modifying another installation.
func Starters(providerID string) []*v1.Blueprint {
	var list v1.ListBlueprintsResponse
	if err := protojson.Unmarshal(starters, &list); err != nil {
		panic("invalid embedded catalog: " + err.Error())
	}
	for _, bp := range list.Blueprints {
		bp.ProviderId = providerID
	}
	return list.Blueprints
}
