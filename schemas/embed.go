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

//go:embed neo4j/001_sid_ontology_and_constraints.cypher
var Neo4jSidConstraints string

//go:embed spicedb/schema.zed
var SpiceDBSchemaZed string

type SQLMigration struct {
	Version string
	SQL     string
}

func OrderedPostgresMigrations() []SQLMigration {
	return []SQLMigration{
		{Version: "001_core_tenancy_and_rls.sql", SQL: PostgresCoreRLS},
		{Version: "002_milestone2_wal_and_quorum.sql", SQL: PostgresMilestone2WALAndQuorum},
		{Version: "003_milestone2_hardening.sql", SQL: PostgresMilestone2Hardening},
		{Version: "004_milestone3_rag_sla_and_webhooks.sql", SQL: PostgresMilestone3RAGSLAWebhooks},
		{Version: "005_milestone4_trace_wal_s3_and_worm.sql", SQL: PostgresMilestone4TraceWALS3WORM},
		{Version: "006_v1_ga_scim_oncall_metering_and_gitops.sql", SQL: PostgresMilestone5V1GA},
	}
}
