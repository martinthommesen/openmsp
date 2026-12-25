package demo

import (
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

// Teams supplies tenant-local targets for starter blueprint routes. Demo
// installations have no external pager until an operator configures one.
func Teams() []*v1.Team {
	return []*v1.Team{
		{Id: id.DemoTeamSrePaymentsID, TenantId: id.DemoTenantFjordBankID, Slug: "sre-payments", DisplayName: "Payments Reliability Squad"},
		{Id: id.DemoTeamFjordPlatformID, TenantId: id.DemoTenantFjordBankID, Slug: "platform-k8s", DisplayName: "Kubernetes Platform Engineering"},
		{Id: id.DemoTeamPlatformK8sID, TenantId: id.DemoTenantOsloLogisticsID, Slug: "platform-k8s", DisplayName: "Oslo Platform Kubernetes Squad"},
		{Id: id.DemoTeamSreSovereignID, TenantId: id.DemoTenantNordicDefenseID, Slug: "sre-sovereign", DisplayName: "Sovereign Airgap Operations"},
	}
}
