// Package demo supplies example data for the in-memory and PostgreSQL profiles.
package demo

import (
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// CompletedOrder is historical. Seeding the catalog must never cause provider writes.
func CompletedOrder(now time.Time) *v1.WorkItem {
	return &v1.WorkItem{
		Id:                     id.DemoWorkItemOsloOrder2018ID,
		TenantId:               id.DemoTenantOsloLogisticsID,
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		DisplayKey:             "OL-ORD-2018",
		Title:                  "Provision Staging Namespace & Telemetry Role for Route-Optimizer v3",
		DescriptionTokenizedMd: "Staging namespace and temporary log access for rollout validation.",
		LifecycleState:         "COMPLETED",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_MINOR,
		Priority:               3,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		RequesterPseudonymId:   id.DemoActorMajaID,
		AssignedTeamId:         id.DemoTeamPlatformK8sID,
		PrimaryResourceUri:     "sid:resource:k8s:ns/staging-dispatch",
		ImpactedCfsUris:        []string{"sid:cfs:oslologistics:fleet-routing"},
		BlueprintId:            id.DemoBlueprintK8sNamespaceID,
		CustomFieldsJson:       `{"namespace_slug":"route-opt-stg","environment":"staging","cpu_quota_cores":16,"cost_center":"CC-4410"}`,
		OrderItems: []*v1.ServiceOrderItem{
			{
				Id:                         id.DeterministicV5("order_item:OL-ORD-2018:1"),
				ItemCode:                   "ns-route-opt-stg",
				OrderAction:                v1.OrderItemAction_ORDER_ITEM_ACTION_ADD,
				ItemState:                  "COMPLETED",
				BlueprintId:                id.DemoBlueprintK8sNamespaceID,
				TargetCfsUri:               "sid:cfs:oslologistics:route-opt-stg",
				ServiceCharacteristicsJson: `{"namespace_slug":"route-opt-stg","environment":"staging","cpu_quota_cores":16,"cost_center":"CC-4410"}`,
				CreatedAt:                  timestamppb.New(now.Add(-18 * time.Minute)),
				UpdatedAt:                  timestamppb.New(now.Add(-12 * time.Minute)),
			},
			{
				Id:                         id.DeterministicV5("order_item:OL-ORD-2018:2"),
				ItemCode:                   "iam-route-opt-logs",
				OrderAction:                v1.OrderItemAction_ORDER_ITEM_ACTION_ADD,
				ItemState:                  "COMPLETED",
				BlueprintId:                id.DemoBlueprintJitRoleAccessID,
				TargetCfsUri:               "sid:cfs:oslologistics:route-opt-logs",
				ServiceCharacteristicsJson: `{"role_slug":"logs-investigator","duration_hours":12,"business_reason":"Staging rollout validation"}`,
				ReliesOnItemCodes:          []string{"ns-route-opt-stg"},
				CreatedAt:                  timestamppb.New(now.Add(-18 * time.Minute)),
				UpdatedAt:                  timestamppb.New(now),
			},
		},
		Version:   1,
		CreatedAt: timestamppb.New(now.Add(-18 * time.Minute)),
		UpdatedAt: timestamppb.New(now),
	}
}
