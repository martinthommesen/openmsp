package bootstrap

import (
	"strings"
	"testing"

	"github.com/martinthommesen/openmsp/internal/id"
)

func TestBootstrapIdentitySelection(t *testing.T) {
	prod := Options{Profile: "production-ha", InitialProviderSlug: "  acme  ", InitialProviderName: " Acme ", InitialPlatformAdmin: " operator "}
	for _, field := range []string{"provider", "root", "demo-provider", "demo-root", "demo-admin", "demo-slug"} {
		t.Run(field, func(t *testing.T) {
			opts := prod
			switch field {
			case "provider":
				opts.InitialProviderID = "invalid"
			case "root":
				opts.InitialRootTenantID = "invalid"
			case "demo-provider":
				opts.InitialProviderID = strings.ToUpper(id.DemoProviderNordicCloudID)
			case "demo-root":
				opts.InitialRootTenantID = strings.ToUpper(id.DemoTenantSharedInfraID)
			case "demo-admin":
				opts.InitialPlatformAdmin = strings.ToUpper(id.DemoActorAstridID)
			case "demo-slug":
				opts.InitialProviderSlug = "NordicCloud-MSP"
			}
			if err := resolveBootstrapIdentities(&opts); err == nil {
				t.Fatal("accepted invalid bootstrap identity")
			}
		})
	}
	if err := resolveBootstrapIdentities(&prod); err != nil {
		t.Fatal(err)
	}
	if prod.InitialProviderID != id.DeterministicV5("provider:acme") || prod.InitialRootTenantID != id.DeterministicV5("root_infra_tenant:"+prod.InitialProviderID) {
		t.Fatal("unexpected generated identities")
	}
	prod.InitialProviderID = strings.ToUpper(prod.InitialProviderID)
	prod.InitialRootTenantID = ""
	compare := prod
	compare.InitialProviderID = strings.ToLower(prod.InitialProviderID)
	if resolveBootstrapIdentities(&prod) != nil || resolveBootstrapIdentities(&compare) != nil || prod.InitialRootTenantID != compare.InitialRootTenantID || prod.InitialProviderID != compare.InitialProviderID {
		t.Fatal("identifier case changed root identity")
	}
	dev := Options{Profile: "k3d-dev"}
	if err := resolveBootstrapIdentities(&dev); err != nil || dev.InitialProviderID != id.DemoProviderNordicCloudID || dev.InitialRootTenantID != id.DemoTenantSharedInfraID {
		t.Fatalf("demo profile identities: %v", err)
	}
}
