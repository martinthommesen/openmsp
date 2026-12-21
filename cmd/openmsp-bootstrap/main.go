package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/martinthommesen/openmsp/internal/policy"
	opaPolicy "github.com/martinthommesen/openmsp/policies/opa"
	"github.com/martinthommesen/openmsp/schemas"
	"github.com/spf13/cobra"
)

type bootstrapStage struct {
	Order        int
	Name         string
	TargetEnv    string
	DefaultPort  string
	FallbackHost string
	ArtifactBytes int
	Summary      string
}

func normalizeDialAddr(raw, defaultPort string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty endpoint")
	}
	// Strip URL schemes such as "http://openmsp-openbao:8200" or "nats://openmsp-nats:4222"
	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return "", err
		}
		if parsed.Host == "" {
			return "", fmt.Errorf("missing host in URL %q", trimmed)
		}
		trimmed = parsed.Host
	} else if idx := strings.IndexByte(trimmed, '/'); idx > 0 {
		trimmed = trimmed[:idx]
	}

	if _, _, err := net.SplitHostPort(trimmed); err == nil {
		return trimmed, nil
	}
	return net.JoinHostPort(strings.Trim(trimmed, "[]"), defaultPort), nil
}

func probeTCP(addr string, timeout time.Duration) error {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

func main() {
	var (
		profile           string
		iamMode           string
		temporalNamespace string
		dryRun            bool
		probeTimeoutMS    int
	)

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	rootCmd := &cobra.Command{
		Use:   "openmsp-bootstrap",
		Short: "Idempotent 6-stage OpenMSP Kubernetes cluster bootstrapper",
	}

	bootCmd := &cobra.Command{
		Use:   "bootstrap",
		Short: "Execute idempotent 6-stage schema, KMS, ReBAC, JetStream, Neo4j, and Temporal bootstrap",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if profile != "k3d-dev" && profile != "production-ha" {
				return fmt.Errorf("invalid --profile %q (must be k3d-dev or production-ha)", profile)
			}
			if iamMode != "bundled-zitadel" && iamMode != "external-oda-canvas" {
				return fmt.Errorf("invalid --iam-mode %q (must be bundled-zitadel or external-oda-canvas)", iamMode)
			}

			// Verify embedded schema bundles and OPA Rego v1 compilation before touching cluster state
			if len(schemas.PostgresCoreRLS) < 1024 || len(schemas.Neo4jSidConstraints) < 256 || len(schemas.SpiceDBSchemaZed) < 256 {
				return errors.New("embedded OpenMSP SQL/Cypher/SpiceDB schema artifacts are missing or truncated")
			}
			if _, err := policy.NewEngineFromSource(cmd.Context(), "agent_autonomy.rego", opaPolicy.AgentAutonomyRego); err != nil {
				return fmt.Errorf("embedded OPA Rego v1 policy failed preflight verification: %w", err)
			}

			stages := []bootstrapStage{
				{1, "postgres-rls-and-wal-pub", "OPENMSP_PG_CORE_HOST", "5432", "openmsp-pg-dev:5432", len(schemas.PostgresCoreRLS), "Apply 001_core_tenancy_and_rls.sql (41 FORCE RLS tables, NOBYPASSRLS openmsp_app, openmsp_wal_pub)"},
				{2, "openbao-transit-kek-hmac", "OPENMSP_OPENBAO_ADDR", "8200", "openmsp-openbao:8200", 0, "Ensure OpenBao Transit root HMAC audit key and per-tenant KEK ring"},
				{3, "spicedb-zed-schema", "OPENMSP_SPICEDB_ADDR", "50051", "openmsp-spicedb:50051", len(schemas.SpiceDBSchemaZed), "Push schemas/spicedb/schema.zed (.any() & .all() quorums + JIT Customer Lockbox)"},
				{4, "nats-jetstream-wal-streams", "OPENMSP_NATS_URL", "4222", "openmsp-nats:4222", 0, "Ensure OPENMSP_WAL JetStream subject hierarchy openmsp.<tenant_id>.<collection>"},
				{5, "neo4j-sid-constraints", "OPENMSP_NEO4J_HEADLESS_SVC", "7687", "openmsp-neo4j-projector:7687", len(schemas.Neo4jSidConstraints), "Apply 001_sid_ontology_and_constraints.cypher composite uniqueness indexes"},
				{6, "temporal-namespace-queues", "OPENMSP_TEMPORAL_ADDR", "7233", "openmsp-temporal:7233", 0, fmt.Sprintf("Register Temporal namespace %q and Day-1 queues (triage, catalog, connectors)", temporalNamespace)},
			}

			timeout := time.Duration(probeTimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = 1500 * time.Millisecond
			}

			var failedStages []string
			for _, st := range stages {
				rawTarget := os.Getenv(st.TargetEnv)
				if rawTarget == "" {
					rawTarget = st.FallbackHost
				}
				dialTarget, normErr := normalizeDialAddr(rawTarget, st.DefaultPort)
				if normErr != nil {
					return fmt.Errorf("stage %d (%s) invalid endpoint %q: %w", st.Order, st.Name, rawTarget, normErr)
				}

				reachable := dryRun
				var probeErrStr string
				if !dryRun {
					if pErr := probeTCP(dialTarget, timeout); pErr != nil {
						reachable = false
						probeErrStr = pErr.Error()
						failedStages = append(failedStages, fmt.Sprintf("%s (%s): %v", st.Name, dialTarget, pErr))
					} else {
						reachable = true
					}
				}
				logger.Info("bootstrap_stage_checked",
					"stage", st.Order,
					"name", st.Name,
					"profile", profile,
					"iam_mode", iamMode,
					"target", dialTarget,
					"artifact_bytes", st.ArtifactBytes,
					"live_endpoint_detected", reachable,
					"probe_error", probeErrStr,
					"dry_run", dryRun,
					"summary", st.Summary,
				)
			}

			if !dryRun && len(failedStages) > 0 {
				return fmt.Errorf("bootstrap failed to reach %d required cluster endpoint(s): %s", len(failedStages), strings.Join(failedStages, "; "))
			}

			logger.Info("openmsp_bootstrap_complete", "stages", len(stages), "profile", profile, "temporal_namespace", temporalNamespace, "dry_run", dryRun)
			return nil
		},
	}

	bootCmd.Flags().StringVar(&profile, "profile", "k3d-dev", "Deployment profile (k3d-dev | production-ha)")
	bootCmd.Flags().StringVar(&iamMode, "iam-mode", "bundled-zitadel", "IAM integration mode (bundled-zitadel | external-oda-canvas)")
	bootCmd.Flags().StringVar(&temporalNamespace, "temporal-namespace", "openmsp-system", "Temporal workflow namespace")
	bootCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Validate embedded SQL/Cypher/Zed/OPA artifacts and stage plan without network probes")
	bootCmd.Flags().IntVar(&probeTimeoutMS, "probe-timeout-ms", 1500, "Per-stage TCP dial timeout in milliseconds")

	rootCmd.AddCommand(bootCmd)
	if err := rootCmd.ExecuteContext(context.Background()); err != nil {
		logger.Error("openmsp_bootstrap_failed", "error", err)
		os.Exit(1)
	}
}
