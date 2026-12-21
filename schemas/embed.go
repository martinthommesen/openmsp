package schemas

import _ "embed"

//go:embed postgres/001_core_tenancy_and_rls.sql
var PostgresCoreRLS string

//go:embed neo4j/001_sid_ontology_and_constraints.cypher
var Neo4jSidConstraints string

//go:embed spicedb/schema.zed
var SpiceDBSchemaZed string
