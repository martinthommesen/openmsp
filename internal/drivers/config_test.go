package drivers

import "testing"

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func TestFromEnvBareSingleBinaryDevDefaultsToInMemory(t *testing.T) {
	cfg, err := FromEnv(mapEnv(nil))
	if err != nil {
		t.Fatalf("FromEnv(empty): %v", err)
	}
	if cfg.Profile != "k3d-dev" ||
		cfg.Storage != StorageMemory ||
		cfg.Stream != StreamMemory ||
		cfg.Authz != AuthzEmbedded ||
		cfg.KMS != KMSLocal ||
		cfg.Graph != GraphMemory {
		t.Fatalf("expected bare k3d-dev defaults to memory/embedded/local, got %+v", cfg)
	}
}

func TestFromEnvProductionHAFailsClosedOnAnyInMemoryDriverOrInsecureTransport(t *testing.T) {
	baseProd := func() map[string]string {
		return map[string]string{
			"OPENMSP_PROFILE":            "production-ha",
			"OPENMSP_PG_DSN":             "postgres://openmsp_app:secret@openmsp-pgbouncer:5432/openmsp?sslmode=require",
			"OPENMSP_PG_REPLICATION_DSN": "postgres://openmsp_wal_replicator:walsecret@openmsp-pg-core-rw:5432/openmsp?replication=database&sslmode=require",
			"OPENMSP_NATS_URL":           "tls://openmsp-nats-0:4222,tls://openmsp-nats-1:4222,tls://openmsp-nats-2:4222",
			"OPENMSP_NATS_TOKEN":         "prod-nats-auth-token",
			"OPENMSP_SPICEDB_ADDR":       "openmsp-spicedb:50051",
			"OPENMSP_SPICEDB_PSK":        "prod-spicedb-psk-0123456789",
			"OPENMSP_OPENBAO_ADDR":       "https://openmsp-openbao:8200",
			"OPENMSP_OPENBAO_TOKEN":      "s.prod-openbao-token",
			"OPENMSP_NEO4J_URIS":         "bolt+s://openmsp-neo4j-0:7687,bolt+s://openmsp-neo4j-1:7687",
			"OPENMSP_NEO4J_PASSWORD":     "prod-neo4j-pass",
		}
	}

	cfg, err := FromEnv(mapEnv(baseProd()))
	if err != nil {
		t.Fatalf("expected valid production-ha config to pass, got %v", err)
	}
	if cfg.Storage != StoragePostgres || cfg.Stream != StreamNATS || cfg.Authz != AuthzSpiceDB || cfg.KMS != KMSOpenBao || cfg.Graph != GraphNeo4j {
		t.Fatalf("unexpected production-ha driver resolution: %+v", cfg)
	}

	forbiddenOverrides := []struct {
		key string
		val string
	}{
		{"OPENMSP_STORAGE_DRIVER", "memory"},
		{"OPENMSP_STREAM_DRIVER", "memory"},
		{"OPENMSP_AUTHZ_DRIVER", "embedded"},
		{"OPENMSP_KMS_DRIVER", "local"},
		{"OPENMSP_GRAPH_DRIVER", "memory"},
		{"OPENMSP_SPICEDB_INSECURE", "true"},
		{"OPENMSP_OPENBAO_ADDR", "http://openmsp-openbao:8200"},
		{"OPENMSP_NATS_URL", "nats://openmsp-nats-0:4222"},
		{"OPENMSP_NATS_TOKEN", ""},
		{"OPENMSP_NEO4J_URIS", "bolt://openmsp-neo4j-0:7687"},
		{"OPENMSP_PG_DSN", "postgres://openmsp_app:secret@openmsp-pgbouncer:5432/openmsp?sslmode=disable"},
		{"OPENMSP_PG_REPLICATION_DSN", ""},
	}
	for _, tc := range forbiddenOverrides {
		env := baseProd()
		env[tc.key] = tc.val
		if _, err := FromEnv(mapEnv(env)); err == nil {
			t.Fatalf("expected production-ha to fail closed when %s=%q", tc.key, tc.val)
		}
	}
}
