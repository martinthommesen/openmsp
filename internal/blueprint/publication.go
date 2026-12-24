package blueprint

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

var keyPattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{2,63}$`)

func ValidKey(key string) bool { return keyPattern.MatchString(key) }

var ErrRevisionConflict = errors.New("published blueprint content is immutable")

func RevisionID(provider, owner, key string, major, minor int32) string {
	return id.DeterministicV5(fmt.Sprintf("blueprint:%s:%s:%s@v%d.%d", provider, owner, key, major, minor))
}

// ApplyDefaults gives the CLI manifest, RPC handler and persisted revision
// the same interpretation of omitted fields.
func ApplyDefaults(next *v1.Blueprint) {
	next.MajorVersion = max(1, next.MajorVersion)
	next.MinorVersion = max(0, next.MinorVersion)
	if next.Kind == v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED {
		next.Kind = v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC
	}
	if next.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_UNSPECIFIED {
		next.Status = v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
	}
	if next.MaxAutonomyTier == v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
		next.MaxAutonomyTier = v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT
	}
}

// PreparePublication runs under the key's publication lock. Drafts may change.
// Once published, only lock metadata and one-way retirement may change. An
// identical retry retains the exact original content, identity and timestamp.
func PreparePublication(versions []*v1.Blueprint, next *v1.Blueprint) error {
	ApplyDefaults(next)
	for _, old := range versions {
		if old == nil || old.ProviderId != next.ProviderId || old.OwnerTenantId != next.OwnerTenantId ||
			old.Key != next.Key || old.MajorVersion != next.MajorVersion || old.MinorVersion != next.MinorVersion {
			continue
		}
		next.Id = old.Id
		next.CreatedAt = old.CreatedAt
		if old.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_DRAFT {
			return nil
		}
		expected, err := ComputeBlueprintProtoManifestSHA256(old)
		if err != nil {
			return fmt.Errorf("read published blueprint: %w", err)
		}
		proposed := proto.Clone(next).(*v1.Blueprint)
		if old.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED && next.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_DEPRECATED {
			proposed.Status = old.Status
		}
		actual, err := ComputeBlueprintProtoManifestSHA256(proposed)
		if err != nil {
			return err
		}
		if actual != expected {
			return fmt.Errorf("%w for %q v%d.%d, publish changes under a new minor version", ErrRevisionConflict, old.Key, old.MajorVersion, old.MinorVersion)
		}
		kept := proto.Clone(old).(*v1.Blueprint)
		kept.Status = next.Status
		kept.GitopsManaged = next.GitopsManaged
		kept.GitopsManifestSha256 = next.GitopsManifestSha256
		kept.GitopsSourceRef = next.GitopsSourceRef
		proto.Reset(next)
		proto.Merge(next, kept)
		return nil
	}
	if next.Id == "" || !id.IsUUID(next.Id) {
		next.Id = RevisionID(next.ProviderId, strings.TrimSpace(next.OwnerTenantId), next.Key, next.MajorVersion, next.MinorVersion)
	}
	return nil
}
