package integration

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	temporalclient "go.temporal.io/sdk/client"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

const (
	pgSuperPass  = "openmsp-pg-super-secret"
	pgAppPass    = "openmsp-pg-app-secret"
	pgWALPass    = "openmsp-pg-wal-secret"
	baoRootToken = "openmsp-openbao-dev-root"
	spicePSK     = "openmsp-spicedb-preshared-key-v2"
	neo4jPass    = "openmsp-neo4j-secret"
	s3AccessKey  = "openmsp-s3-access"
	s3SecretKey  = "openmsp-s3-secret-key-01234567"
)

func postgresService() *dockerService {
	return &dockerService{image: "pgvector/pgvector:pg17", port: "5432",
		env: []string{"POSTGRES_PASSWORD=" + pgSuperPass, "POSTGRES_DB=openmsp"},
		cmd: []string{"postgres", "-c", "wal_level=logical", "-c", "max_replication_slots=8", "-c", "max_wal_senders=8"}}
}

func natsService() *dockerService {
	return &dockerService{image: "nats:2.10.24-alpine", port: "4222", cmd: []string{"-js"}}
}

func neo4jService() *dockerService {
	return &dockerService{image: "neo4j:5.26-community", port: "7687",
		env: []string{"NEO4J_AUTH=neo4j/" + neo4jPass, "NEO4J_server_memory_heap_initial__size=128m",
			"NEO4J_server_memory_heap_max__size=256m", "NEO4J_server_memory_pagecache_size=64m"}}
}

func seaweedService(t *testing.T) *dockerService {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s3.json")
	config := fmt.Sprintf(`{"identities":[{"name":"openmsp-s3","credentials":[{"accessKey":%q,"secretKey":%q}],"actions":["Admin","Read","List","Tagging","Write"]}]}`, s3AccessKey, s3SecretKey)
	if err := os.WriteFile(path, []byte(config), 0o644); err != nil {
		t.Fatalf("write s3.json: %v", err)
	}
	// All components run in one process. Advertise loopback internally and
	// expose the S3 listener through the published port.
	return &dockerService{image: "chrislusf/seaweedfs:3.80", port: "8333",
		flags: []string{"-v", path + ":/etc/seaweedfs/s3.json:ro"},
		cmd:   []string{"server", "-ip=127.0.0.1", "-ip.bind=0.0.0.0", "-dir=/data", "-master.volumeSizeLimitMB=64", "-volume.max=64", "-s3", "-s3.port=8333", "-s3.config=/etc/seaweedfs/s3.json"}}
}

type stackNeeds struct{ replica, temporal, seaweed bool }

type liveStack struct {
	pg, neo, replica                                                          *dockerService
	pgSuperDSN, pgAppDSN, pgReplDSN                                           string
	natsURL, baoAddr, spiceAddr, neoURI, replicaURI, temporalAddr, s3Endpoint string
	temporal                                                                  temporalclient.Client
}

func startLiveStack(t *testing.T, ctx context.Context, needs stackNeeds) *liveStack {
	t.Helper()
	s := &liveStack{pg: postgresService(), neo: neo4jService()}
	js := natsService()
	spice := &dockerService{image: "authzed/spicedb:v1.39.1", port: "50051",
		cmd: []string{"serve", "--grpc-preshared-key=" + spicePSK, "--datastore-engine=memory"}}
	bao := &dockerService{image: "quay.io/openbao/openbao:2.1.0", port: "8200",
		cmd: []string{"server", "-dev", "-dev-root-token-id=" + baoRootToken, "-dev-listen-address=0.0.0.0:8200"}}
	services := []*dockerService{s.pg, js, spice, bao, s.neo}
	if needs.replica {
		s.replica = neo4jService()
		services = append(services, s.replica)
	}
	var temporal, seaweed *dockerService
	if needs.temporal {
		temporal = &dockerService{image: "temporalio/admin-tools:1.26.2", port: "7233",
			flags: []string{"--entrypoint", "temporal"},
			cmd:   []string{"server", "start-dev", "--ip", "0.0.0.0", "--port", "7233", "--headless"}}
		services = append(services, temporal)
	}
	if needs.seaweed {
		seaweed = seaweedService(t)
		services = append(services, seaweed)
	}
	startContainers(t, ctx, services...)

	s.pgSuperDSN = fmt.Sprintf("postgres://postgres:%s@%s/openmsp?sslmode=disable", pgSuperPass, s.pg.hostPort)
	s.pgAppDSN = fmt.Sprintf("postgres://openmsp_app:%s@%s/openmsp?sslmode=disable", pgAppPass, s.pg.hostPort)
	s.pgReplDSN = fmt.Sprintf("postgres://openmsp_wal_replicator:%s@%s/openmsp?sslmode=disable&replication=database", pgWALPass, s.pg.hostPort)
	s.natsURL = "nats://" + js.hostPort
	s.baoAddr = "http://" + bao.hostPort
	s.spiceAddr = spice.hostPort
	s.neoURI = "bolt://" + s.neo.hostPort

	waitPostgres(t, ctx, s.pgSuperDSN)
	waitJetStream(t, ctx, s.natsURL)
	waitHTTP(t, ctx, "OpenBao", s.baoAddr+"/v1/sys/health", http.StatusOK)
	waitSpiceDB(t, ctx, s.spiceAddr)
	waitNeo4j(t, ctx, s.neoURI)
	if needs.replica {
		s.replicaURI = "bolt://" + s.replica.hostPort
		waitNeo4j(t, ctx, s.replicaURI)
	}
	if needs.seaweed {
		s.s3Endpoint = "http://" + seaweed.hostPort
		// A configured S3 gateway rejects anonymous bucket listings.
		waitHTTP(t, ctx, "SeaweedFS S3", s.s3Endpoint+"/", http.StatusForbidden)
	}
	if needs.temporal {
		s.temporalAddr = temporal.hostPort
		waitReady(t, ctx, "Temporal", 45*time.Second, func(ctx context.Context) error {
			c, err := temporalclient.DialContext(ctx, temporalclient.Options{HostPort: s.temporalAddr, Namespace: "default"})
			if err != nil {
				return err
			}
			s.temporal = c
			t.Cleanup(c.Close)
			return nil
		})
	}
	return s
}

func waitPostgres(t *testing.T, ctx context.Context, dsn string) {
	t.Helper()
	waitReady(t, ctx, "PostgreSQL", 45*time.Second, func(ctx context.Context) error {
		c, err := pgx.Connect(ctx, dsn)
		if err != nil {
			return err
		}
		defer c.Close(ctx)
		var level string
		if err := c.QueryRow(ctx, "SHOW wal_level").Scan(&level); err != nil {
			return err
		}
		if level != "logical" {
			return fmt.Errorf("expected wal_level=logical, got %q", level)
		}
		return nil
	})
}

func waitJetStream(t *testing.T, ctx context.Context, url string) {
	t.Helper()
	waitReady(t, ctx, "NATS JetStream", 25*time.Second, func(ctx context.Context) error {
		nc, err := nats.Connect(url, nats.Timeout(time.Second), nats.NoReconnect())
		if err != nil {
			return err
		}
		defer nc.Close()
		js, err := jetstream.New(nc)
		if err != nil {
			return err
		}
		_, err = js.AccountInfo(ctx)
		return err
	})
}

func waitHTTP(t *testing.T, ctx context.Context, name, url string, want int) {
	t.Helper()
	waitReady(t, ctx, name, 30*time.Second, func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			return fmt.Errorf("GET %s returned %s, want %d", url, resp.Status, want)
		}
		return nil
	})
}

func waitSpiceDB(t *testing.T, ctx context.Context, addr string) {
	t.Helper()
	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	client := healthpb.NewHealthClient(cc)
	waitReady(t, ctx, "SpiceDB", 30*time.Second, func(ctx context.Context) error {
		resp, err := client.Check(ctx, &healthpb.HealthCheckRequest{})
		if err != nil {
			return err
		}
		if resp.Status != healthpb.HealthCheckResponse_SERVING {
			return fmt.Errorf("service status %s", resp.Status)
		}
		return nil
	})
}

func waitNeo4j(t *testing.T, ctx context.Context, uri string) {
	t.Helper()
	waitReady(t, ctx, "Neo4j "+uri, 75*time.Second, func(ctx context.Context) error {
		drv, err := neo4j.NewDriverWithContext(uri, neo4j.BasicAuth("neo4j", neo4jPass, ""))
		if err != nil {
			return err
		}
		defer drv.Close(ctx)
		return drv.VerifyConnectivity(ctx)
	})
}
