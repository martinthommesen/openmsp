package schemas

import _ "embed"

//go:embed postgres/001_core_tenancy_and_rls.sql
var PostgresCoreRLS string

//go:embed postgres/002_milestone2_wal_and_quorum.sql
var PostgresMilestone2WALAndQuorum string

//go:embed postgres/003_milestone2_hardening.sql
var PostgresMilestone2Hardening string

//go:embed postgres/004_milestone3_rag_sla_and_webhooks.sql
var PostgresMilestone3RAGSLAWebhooks string

//go:embed postgres/005_milestone4_trace_wal_s3_and_worm.sql
var PostgresMilestone4TraceWALS3WORM string

//go:embed postgres/006_v1_ga_scim_oncall_metering_and_gitops.sql
var PostgresMilestone5V1GA string

//go:embed postgres/007_v1_0_1_hardening.sql
var PostgresV101Hardening string

//go:embed postgres/008_relay_delivery.sql
var PostgresRelayDelivery string

//go:embed postgres/009_webhook_cutover.sql
var PostgresWebhookCutover string

//go:embed postgres/010_portal_services.sql
var PostgresPortalServices string

//go:embed postgres/011_blueprint_rules.sql
var PostgresBlueprintRules string

//go:embed postgres/012_sla_targets.sql
var PostgresSLATargets string

//go:embed postgres/013_execution_status.sql
var PostgresExecutionStatus string

//go:embed postgres/014_command_delivery.sql
var PostgresCommandDelivery string

//go:embed postgres/015_alarm_origin.sql
var PostgresAlarmOrigin string

//go:embed postgres/016_discovery_refresh.sql
var PostgresDiscoveryRefresh string

//go:embed postgres/017_paging_claims.sql
var PostgresPagingClaims string

//go:embed postgres/018_delivery_ordering.sql
var PostgresDeliveryOrdering string

//go:embed postgres/019_swarm_writes.sql
var PostgresSwarmWrites string

//go:embed postgres/020_webhook_claims.sql
var PostgresWebhookClaims string

//go:embed postgres/021_usage_documents.sql
var PostgresUsageDocuments string

//go:embed postgres/022_usage_facts.sql
var PostgresUsageFacts string

//go:embed postgres/023_workload_aliases.sql
var PostgresWorkloadAliases string

//go:embed postgres/024_delivery_history.sql
var PostgresDeliveryHistory string

//go:embed postgres/025_execution_runs.sql
var PostgresExecutionRuns string

//go:embed postgres/026_provider_operations.sql
var PostgresProviderOperations string

//go:embed postgres/027_incident_resolution.sql
var PostgresIncidentResolution string

//go:embed postgres/028_service_order_operations.sql
var PostgresServiceOrderOperations string

//go:embed postgres/029_jit_evidence.sql
var PostgresJITEvidence string

//go:embed postgres/030_approval_versions.sql
var PostgresApprovalVersions string

//go:embed postgres/031_approval_binding_revision.sql
var PostgresApprovalBindingRevision string

//go:embed postgres/032_maintenance_windows.sql
var PostgresMaintenanceWindows string

//go:embed postgres/033_alarm_versions.sql
var PostgresAlarmVersions string

//go:embed postgres/034_tenant_settings.sql
var PostgresTenantSettings string

//go:embed postgres/035_override_history.sql
var PostgresOverrideHistory string

//go:embed postgres/036_attachment_lifecycle.sql
var PostgresAttachmentLifecycle string

//go:embed postgres/037_alias_revisions.sql
var PostgresAliasRevisions string

//go:embed postgres/038_knowledge_erasure.sql
var PostgresKnowledgeErasure string

//go:embed postgres/039_private_command_receipts.sql
var PostgresPrivateCommandReceipts string

//go:embed postgres/040_subject_profiles.sql
var PostgresSubjectProfiles string

//go:embed postgres/041_scim_token_receipts.sql
var PostgresScimTokenReceipts string

//go:embed postgres/042_directory_groups.sql
var PostgresDirectoryGroups string

//go:embed postgres/043_directory_access.sql
var PostgresDirectoryAccess string

//go:embed postgres/044_sla_revisions.sql
var PostgresSLARevisions string

//go:embed postgres/045_role_labels.sql
var PostgresRoleLabels string

//go:embed postgres/046_meter_registered_keys.sql
var PostgresMeterRegisteredKeys string

//go:embed postgres/047_team_revisions.sql
var PostgresTeamRevisions string

//go:embed postgres/048_ticket_relationships.sql
var PostgresTicketRelationships string

//go:embed postgres/049_alarm_sources.sql
var PostgresAlarmSources string

//go:embed postgres/050_alarm_pages.sql
var PostgresAlarmPages string

//go:embed postgres/051_provider_version.sql
var PostgresProviderVersion string

//go:embed postgres/052_execution_history.sql
var PostgresExecutionHistory string

//go:embed postgres/053_trace_notifications.sql
var PostgresTraceNotifications string

//go:embed postgres/054_approval_deadlines.sql
var PostgresApprovalDeadlines string

//go:embed postgres/055_integration_history.sql
var PostgresIntegrationHistory string

//go:embed postgres/056_graph_observation_ms.sql
var PostgresGraphObservationMS string

//go:embed postgres/057_inventory_order.sql
var PostgresInventoryOrder string

//go:embed postgres/058_paging_queue.sql
var PostgresPagingQueue string

//go:embed neo4j/001_sid_ontology_and_constraints.cypher
var Neo4jSidConstraints string

//go:embed spicedb/schema.zed
var SpiceDBSchemaZed string

type SQLMigration struct {
	Version                 string
	SQL                     string
	AcceptedLegacyChecksums []string
}

func OrderedPostgresMigrations() []SQLMigration {
	return []SQLMigration{
		{Version: "001_core_tenancy_and_rls.sql", SQL: PostgresCoreRLS},
		{Version: "002_milestone2_wal_and_quorum.sql", SQL: PostgresMilestone2WALAndQuorum},
		{Version: "003_milestone2_hardening.sql", SQL: PostgresMilestone2Hardening},
		{Version: "004_milestone3_rag_sla_and_webhooks.sql", SQL: PostgresMilestone3RAGSLAWebhooks},
		{Version: "005_milestone4_trace_wal_s3_and_worm.sql", SQL: PostgresMilestone4TraceWALS3WORM},
		{
			Version: "006_v1_ga_scim_oncall_metering_and_gitops.sql",
			SQL:     PostgresMilestone5V1GA,
			AcceptedLegacyChecksums: []string{
				"8226b1a1e782b7c94e8fc3392b64842a7c8acd751dbd603237c8f804578d3ab0",
			},
		},
		{Version: "007_v1_0_1_hardening.sql", SQL: PostgresV101Hardening},
		{Version: "008_relay_delivery.sql", SQL: PostgresRelayDelivery},
		{Version: "009_webhook_cutover.sql", SQL: PostgresWebhookCutover},
		{Version: "010_portal_services.sql", SQL: PostgresPortalServices},
		{Version: "011_blueprint_rules.sql", SQL: PostgresBlueprintRules},
		{Version: "012_sla_targets.sql", SQL: PostgresSLATargets},
		{Version: "013_execution_status.sql", SQL: PostgresExecutionStatus},
		{Version: "014_command_delivery.sql", SQL: PostgresCommandDelivery},
		{Version: "015_alarm_origin.sql", SQL: PostgresAlarmOrigin},
		{Version: "016_discovery_refresh.sql", SQL: PostgresDiscoveryRefresh},
		{Version: "017_paging_claims.sql", SQL: PostgresPagingClaims},
		{Version: "018_delivery_ordering.sql", SQL: PostgresDeliveryOrdering},
		{Version: "019_swarm_writes.sql", SQL: PostgresSwarmWrites},
		{Version: "020_webhook_claims.sql", SQL: PostgresWebhookClaims},
		{Version: "021_usage_documents.sql", SQL: PostgresUsageDocuments},
		{Version: "022_usage_facts.sql", SQL: PostgresUsageFacts},
		{Version: "023_workload_aliases.sql", SQL: PostgresWorkloadAliases},
		{Version: "024_delivery_history.sql", SQL: PostgresDeliveryHistory},
		{Version: "025_execution_runs.sql", SQL: PostgresExecutionRuns},
		{Version: "026_provider_operations.sql", SQL: PostgresProviderOperations},
		{Version: "027_incident_resolution.sql", SQL: PostgresIncidentResolution},
		{Version: "028_service_order_operations.sql", SQL: PostgresServiceOrderOperations},
		{Version: "029_jit_evidence.sql", SQL: PostgresJITEvidence},
		{Version: "030_approval_versions.sql", SQL: PostgresApprovalVersions},
		{Version: "031_approval_binding_revision.sql", SQL: PostgresApprovalBindingRevision},
		{Version: "032_maintenance_windows.sql", SQL: PostgresMaintenanceWindows},
		{Version: "033_alarm_versions.sql", SQL: PostgresAlarmVersions},
		{Version: "034_tenant_settings.sql", SQL: PostgresTenantSettings},
		{Version: "035_override_history.sql", SQL: PostgresOverrideHistory},
		{Version: "036_attachment_lifecycle.sql", SQL: PostgresAttachmentLifecycle},
		{Version: "037_alias_revisions.sql", SQL: PostgresAliasRevisions},
		{Version: "038_knowledge_erasure.sql", SQL: PostgresKnowledgeErasure},
		{Version: "039_private_command_receipts.sql", SQL: PostgresPrivateCommandReceipts},
		{Version: "040_subject_profiles.sql", SQL: PostgresSubjectProfiles},
		{Version: "041_scim_token_receipts.sql", SQL: PostgresScimTokenReceipts},
		{Version: "042_directory_groups.sql", SQL: PostgresDirectoryGroups},
		{Version: "043_directory_access.sql", SQL: PostgresDirectoryAccess},
		{Version: "044_sla_revisions.sql", SQL: PostgresSLARevisions},
		{Version: "045_role_labels.sql", SQL: PostgresRoleLabels},
		{Version: "046_meter_registered_keys.sql", SQL: PostgresMeterRegisteredKeys},
		{Version: "047_team_revisions.sql", SQL: PostgresTeamRevisions},
		{Version: "048_ticket_relationships.sql", SQL: PostgresTicketRelationships},
		{Version: "049_alarm_sources.sql", SQL: PostgresAlarmSources},
		{Version: "050_alarm_pages.sql", SQL: PostgresAlarmPages},
		{Version: "051_provider_version.sql", SQL: PostgresProviderVersion},
		{Version: "052_execution_history.sql", SQL: PostgresExecutionHistory},
		{Version: "053_trace_notifications.sql", SQL: PostgresTraceNotifications},
		{Version: "054_approval_deadlines.sql", SQL: PostgresApprovalDeadlines},
		{Version: "055_integration_history.sql", SQL: PostgresIntegrationHistory},
		{Version: "056_graph_observation_ms.sql", SQL: PostgresGraphObservationMS},
		{Version: "057_inventory_order.sql", SQL: PostgresInventoryOrder},
		{Version: "058_paging_queue.sql", SQL: PostgresPagingQueue},
	}
}
