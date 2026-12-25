package demo

import (
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func PartyRoles() []*v1.PartyRole {
	tFjord, tOslo := id.DemoTenantFjordBankID, id.DemoTenantOsloLogisticsID
	return []*v1.PartyRole{
		{Id: id.DeterministicV5("party-role:" + tFjord + ":astrid-sre"), TenantId: tFjord, RoleName: "Lead SRE", EngagedSubjectId: id.DemoActorAstridID, SpicedbRelation: "eligible_jit_operator", Status: "approved"},
		{Id: id.DeterministicV5("party-role:" + tFjord + ":erik-sre"), TenantId: tFjord, RoleName: "Peer SRE", EngagedSubjectId: id.DemoActorErikID, SpicedbRelation: "eligible_jit_operator", Status: "approved"},
		{Id: id.DeterministicV5("party-role:" + tFjord + ":henrik-approver"), TenantId: tFjord, RoleName: "Production approver", EngagedSubjectId: id.DemoActorHenrikID, SpicedbRelation: "client_approver", Status: "approved"},

		{Id: id.DeterministicV5("party-role:" + tOslo + ":astrid-sre"), TenantId: tOslo, RoleName: "Lead SRE", EngagedSubjectId: id.DemoActorAstridID, SpicedbRelation: "eligible_jit_operator", Status: "approved"},
	}
}
