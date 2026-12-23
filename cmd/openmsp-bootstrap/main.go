package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/policy"
	opaPolicy "github.com/martinthommesen/openmsp/policies/opa"
	"github.com/martinthommesen/openmsp/schemas"
	"github.com/spf13/cobra"
)

func main() {
	var (
		profile           string
		iamMode           string
		temporalNamespace string
		dryRun            bool
	)

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	rootCmd := &cobra.Command{
		Use:   "openmsp-bootstrap",
		Short: "Idempotent 6-stage OpenMSP Kubernetes cluster bootstrapper",
	}

	bootCmd := &cobra.Command{
		Use:   "bootstrap",
		Short: "Execute idempotent 6-stage schema, KMS, ReBAC, JetStream, Neo4j, and profile-aware seeding bootstrap",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if profile != "k3d-dev" && profile != "production-ha" {
				return fmt.Errorf("invalid --profile %q (must be k3d-dev or production-ha)", profile)
			}
			if iamMode != "bundled-zitadel" && iamMode != "external-oda-canvas" {
				return fmt.Errorf("invalid --iam-mode %q (must be bundled-zitadel or external-oda-canvas)", iamMode)
			}

			// Preflight: validate embedded SQL/Cypher/Zed artifacts + OPA Rego v1 compilation
			if len(schemas.PostgresCoreRLS) < 1024 ||
				len(schemas.PostgresMilestone2WALAndQuorum) < 256 ||
				len(schemas.PostgresMilestone2Hardening) < 256 ||
				len(schemas.PostgresMilestone3RAGSLAWebhooks) < 256 ||
				len(schemas.PostgresMilestone4TraceWALS3WORM) < 256 ||
				len(schemas.PostgresMilestone5V1GA) < 256 ||
				len(schemas.Neo4jSidConstraints) < 256 ||
				len(schemas.SpiceDBSchemaZed) < 256 {
				return errors.New("embedded OpenMSP SQL/Cypher/SpiceDB schema artifacts are missing or truncated")
			}
			if _, err := policy.NewEngineFromSource(cmd.Context(), "agent_autonomy.rego", opaPolicy.AgentAutonomyRego); err != nil {
				return fmt.Errorf("embedded OPA Rego v1 policy failed preflight verification: %w", err)
			}

			if dryRun {
				cypherStmts := bootstrap.ParseCypherDDLStatements(schemas.Neo4jSidConstraints)
				logger.Info("openmsp_bootstrap_dry_run_ok",
					"profile", profile,
					"iam_mode", iamMode,
					"temporal_namespace", temporalNamespace,
					"postgres_migrations", len(schemas.OrderedPostgresMigrations()),
					"neo4j_ddl_statements", len(cypherStmts),
					"spicedb_schema_bytes", len(schemas.SpiceDBSchemaZed),
				)
				return nil
			}

			getenv := func(k string) string {
				if k == "OPENMSP_PROFILE" {
					return profile
				}
				return os.Getenv(k)
			}
			drvCfg, err := drivers.FromEnv(getenv)
			if err != nil {
				return fmt.Errorf("resolve bootstrap driver config: %w", err)
			}

			appPass := firstNonEmpty(os.Getenv("OPENMSP_PG_APP_PASSWORD"), os.Getenv("OPENMSP_PG_PASSWORD"))
			walPass := firstNonEmpty(os.Getenv("OPENMSP_PG_WAL_PASSWORD"), os.Getenv("OPENMSP_PG_REPLICATION_PASSWORD"))
			pgAppDSN := drvCfg.PostgresAppDSN
			if pgAppDSN == "" && strings.TrimSpace(os.Getenv("OPENMSP_PG_CORE_HOST")) != "" {
				sslDefault := "disable"
				if profile == "production-ha" {
					sslDefault = "require"
				}
				sslMode := firstNonEmpty(os.Getenv("OPENMSP_PG_SSLMODE"), sslDefault)
				pgPort := firstNonEmpty(os.Getenv("OPENMSP_PG_PORT"), "5432")
				pgDB := firstNonEmpty(os.Getenv("OPENMSP_PG_DATABASE"), "openmsp")
				u := &url.URL{
					Scheme: "postgres",
					Host:   strings.TrimSpace(os.Getenv("OPENMSP_PG_CORE_HOST")) + ":" + pgPort,
					Path:   "/" + pgDB,
				}
				if appPass != "" {
					u.User = url.UserPassword("openmsp_app", appPass)
				} else {
					u.User = url.User("openmsp_app")
				}
				q := url.Values{}
				q.Set("sslmode", sslMode)
				u.RawQuery = q.Encode()
				pgAppDSN = u.String()
			}

			var zitadelRedirects, zitadelPostLogout []string
			for _, u := range strings.Split(os.Getenv("OPENMSP_ZITADEL_REDIRECT_URIS"), ",") {
				if trimmed := strings.TrimSpace(u); trimmed != "" {
					zitadelRedirects = append(zitadelRedirects, trimmed)
				}
			}
			for _, u := range strings.Split(os.Getenv("OPENMSP_ZITADEL_POST_LOGOUT_URIS"), ",") {
				if trimmed := strings.TrimSpace(u); trimmed != "" {
					zitadelPostLogout = append(zitadelPostLogout, trimmed)
				}
			}

			res, err := bootstrap.Run(cmd.Context(), bootstrap.Options{
				Profile:               profile,
				IAMMode:               iamMode,
				PostgresBootstrapDSN:  drvCfg.PostgresBootstrapDSN,
				PostgresAppDSN:        pgAppDSN,
				PostgresAppPassword:   appPass,
				PostgresWALPassword:   walPass,
				OpenBaoAddr:           drvCfg.OpenBaoAddr,
				OpenBaoToken:          drvCfg.OpenBaoToken,
				OpenBaoNamespace:      drvCfg.OpenBaoNamespace,
				OpenBaoTransitMount:   drvCfg.OpenBaoTransitMount,
				SpiceDBAddr:           drvCfg.SpiceDBAddr,
				SpiceDBPSK:            drvCfg.SpiceDBPresharedKey,
				SpiceDBInsecure:       drvCfg.SpiceDBInsecure,
				SpiceDBTLSCACertFile:  drvCfg.SpiceDBTLSCACertFile,
				NATSURL:               drvCfg.NATSURL,
				NATSToken:             drvCfg.NATSToken,
				NATSCredsFile:         drvCfg.NATSCredsFile,
				Neo4jBoltURIs:         drvCfg.Neo4jBoltURIs,
				Neo4jUsername:         drvCfg.Neo4jUsername,
				Neo4jPassword:         drvCfg.Neo4jPassword,
				S3InternalEndpoint:    drvCfg.S3InternalEndpoint,
				S3Region:              drvCfg.S3Region,
				S3AccessKey:           drvCfg.S3AccessKey,
				S3SecretKey:           drvCfg.S3SecretKey,
				S3AttachmentsBucket:   drvCfg.S3AttachmentsBucket,
				S3AuditWORMBucket:     drvCfg.S3AuditWORMBucket,
				InternalTLSCACertFile: drvCfg.InternalTLSCACertFile,
				ZitadelAdminURL:       os.Getenv("OPENMSP_ZITADEL_ADMIN_URL"),
				ZitadelAdminPAT:       os.Getenv("OPENMSP_ZITADEL_ADMIN_PAT"),
				ZitadelHostHeader:     os.Getenv("OPENMSP_ZITADEL_HOST_HEADER"),
				ZitadelRedirectURIs:   zitadelRedirects,
				ZitadelPostLogoutURIs: zitadelPostLogout,
				InitialProviderID:     os.Getenv("OPENMSP_INITIAL_PROVIDER_ID"),
				InitialProviderSlug:   os.Getenv("OPENMSP_INITIAL_PROVIDER_SLUG"),
				InitialProviderName:   os.Getenv("OPENMSP_INITIAL_PROVIDER_NAME"),
				InitialRootTenantID:   os.Getenv("OPENMSP_INITIAL_ROOT_TENANT_ID"),
				InitialPlatformAdmin:  os.Getenv("OPENMSP_INITIAL_ADMIN_SUBJECT_ID"),
				EmailPepper:           []byte(os.Getenv("OPENMSP_EMAIL_PEPPER")),
				Logger:                logger,
			})
			if err != nil {
				return err
			}

			logger.Info("openmsp_bootstrap_complete",
				"profile", profile,
				"temporal_namespace", temporalNamespace,
				"store_epoch_id", res.StoreEpochID,
				"provider_id", res.ProviderID,
				"root_infra_tenant_id", res.RootInfraTenantID,
				"oidc_web_client_id", res.OIDCWebClientID,
				"zitadel_project_id", res.ZitadelProjectID,
				"seeded_tenants", res.SeededTenants,
				"spicedb_zed_token", res.LatestZedToken,
			)
			return nil
		},
	}

	bootCmd.Flags().StringVar(&profile, "profile", "k3d-dev", "Deployment profile (k3d-dev | production-ha)")
	bootCmd.Flags().StringVar(&iamMode, "iam-mode", "bundled-zitadel", "IAM integration mode (bundled-zitadel | external-oda-canvas)")
	bootCmd.Flags().StringVar(&temporalNamespace, "temporal-namespace", "openmsp-system", "Temporal workflow namespace")
	bootCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Validate embedded SQL/Cypher/Zed/OPA artifacts without network operations")

	rootCmd.AddCommand(bootCmd)
	if err := rootCmd.ExecuteContext(context.Background()); err != nil {
		logger.Error("openmsp_bootstrap_failed", "error", err)
		os.Exit(1)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
