package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/cli"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/spf13/cobra"
)

func newCLIHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func validateCLIServerURL(rawURL string, allowInsecureHTTP bool) error {
	trimmed := strings.TrimSpace(rawURL)
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("invalid --server URL %q (expected https://<host> or http://localhost:<port>)", rawURL)
	}
	if u.Scheme == "http" && !isLoopbackHostname(u.Hostname()) {
		envAllow := strings.EqualFold(strings.TrimSpace(os.Getenv("OPENMSP_CLI_ALLOW_INSECURE_HTTP")), "true")
		if !allowInsecureHTTP && !envAllow {
			return fmt.Errorf("refusing to transmit Bearer credentials over plaintext HTTP to non-loopback host %q; use https:// or pass --allow-insecure-http", u.Hostname())
		}
	}
	return nil
}

func resolveBearerToken(ctx context.Context, hc *http.Client, serverURL, explicitToken, actorID, actorRole, boundTenant string) (string, error) {
	if tok := strings.TrimSpace(explicitToken); tok != "" {
		return tok, nil
	}
	if envTok := strings.TrimSpace(os.Getenv("OPENMSP_AUTH_TOKEN")); envTok != "" {
		return envTok, nil
	}
	body, _ := json.Marshal(map[string]string{
		"actor_id":  actorID,
		"role":      actorRole,
		"tenant_id": boundTenant,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(serverURL, "/")+"/auth/dev/token", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("connect to control-plane %s: %w", serverURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", errors.New("production-ha requires --token or OPENMSP_AUTH_TOKEN (dev token endpoint is disabled)")
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("dev token exchange failed with HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil || parsed.AccessToken == "" {
		return "", errors.New("failed to decode signed dev JWT")
	}
	return parsed.AccessToken, nil
}

func remoteEditions(ctx context.Context, c openmspv1connect.CatalogServiceClient, ownerTenantID, key string, major int32) ([]*v1.Blueprint, error) {
	if major <= 0 {
		major = 1
	}
	cleanOwner := strings.TrimSpace(ownerTenantID)
	res, err := c.ListBlueprints(ctx, connect.NewRequest(&v1.ListBlueprintsRequest{
		TenantId: cleanOwner,
	}))
	if err != nil {
		return nil, err
	}
	var editions []*v1.Blueprint
	for _, bp := range res.Msg.Blueprints {
		if bp != nil && bp.Key == key && bp.MajorVersion == major && strings.TrimSpace(bp.OwnerTenantId) == cleanOwner {
			editions = append(editions, bp)
		}
	}
	return editions, nil
}

func findRemoteBlueprint(ctx context.Context, c openmspv1connect.CatalogServiceClient, ownerTenantID, key string, major int32) (*v1.Blueprint, error) {
	editions, err := remoteEditions(ctx, c, ownerTenantID, key, major)
	if err != nil || len(editions) == 0 {
		return nil, err
	}
	return editions[0], nil
}

func isInteractiveStdin() bool {
	st, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (st.Mode() & os.ModeCharDevice) != 0
}

func commandKey(raw string) string {
	if key := strings.TrimSpace(raw); key != "" {
		return key
	}
	key := id.NewV7()
	fmt.Fprintf(os.Stderr, "Retry this command with --idempotency-key %s if the response is lost.\n", key)
	return key
}

func main() {
	var (
		serverURL         string
		authToken         string
		actorID           string
		actorRole         string
		actorTenant       string
		allowInsecureHTTP bool
	)

	defaultURL := os.Getenv("OPENMSP_SERVER_URL")
	if defaultURL == "" {
		defaultURL = "http://localhost:8080"
	}
	hc := newCLIHTTPClient()

	clientOpts := func(ctx context.Context) (connect.ClientOption, error) {
		if err := validateCLIServerURL(serverURL, allowInsecureHTTP); err != nil {
			return nil, err
		}
		jwt, err := resolveBearerToken(ctx, hc, serverURL, authToken, actorID, actorRole, actorTenant)
		if err != nil {
			return nil, err
		}
		return connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				req.Header().Set("Authorization", "Bearer "+jwt)
				return next(ctx, req)
			}
		})), nil
	}

	rootCmd := &cobra.Command{
		Use:     "openmsp",
		Version: "1.0.1",
		Short:   "OpenMSP v1.0.1 Operator, GitOps Blueprint-as-Code, JIT Lockbox & WORM Audit CLI",
	}
	rootCmd.PersistentFlags().StringVar(&serverURL, "server", defaultURL, "OpenMSP Control Plane URL")
	rootCmd.PersistentFlags().StringVar(&authToken, "token", "", "OIDC Bearer JWT (or set OPENMSP_AUTH_TOKEN; auto-mints signed dev JWT in k3d-dev)")
	rootCmd.PersistentFlags().StringVar(&actorID, "actor", id.DemoActorAstridID, "Dev persona actor UUID (used only when minting k3d-dev JWT)")
	rootCmd.PersistentFlags().StringVar(&actorRole, "role", "msp_operator", "Dev persona role (msp_operator | msp_lead | client_admin | client_approver | compliance_auditor)")
	rootCmd.PersistentFlags().StringVar(&actorTenant, "bound-tenant", "", "Bound tenant ID for client_* dev JWTs")
	rootCmd.PersistentFlags().BoolVar(&allowInsecureHTTP, "allow-insecure-http", false, "Allow plaintext http:// to non-loopback control-plane hosts (dev/cluster-internal only)")

	devCmd := &cobra.Command{Use: "dev", Short: "Local k3d + Tilt persistent dev stack and disposable smoke helpers"}
	devUpCmd := &cobra.Command{
		Use:   "up",
		Short: "Print canonical persistent k3d + Tilt startup sequence and unified port map",
		RunE: func(_ *cobra.Command, _ []string) error {
			fmt.Println("OpenMSP v1.0.1 Persistent Local Development Stack (k3d + Tilt):")
			fmt.Println("  1. k3d cluster create --config deploy/k3d/k3d-cluster.yaml")
			fmt.Println("  2. tilt up   # Creates namespace 'openmsp', deploys Helm k3d-dev, and forwards ports")
			fmt.Println()
			fmt.Println("Unified 127.0.0.1 Port Map (zero host :8080 clash):")
			fmt.Println("  - Control Plane ConnectRPC, SCIM 2.0 & TMF v5: http://localhost:8080")
			fmt.Println("  - Isolated Internal Prometheus Metrics:        http://localhost:9090/metrics")
			fmt.Println("  - Operator Command Console & Client Portal:    http://localhost:5173")
			fmt.Println("  - SeaweedFS S3 Presigned Attachments Endpoint: http://localhost:8333")
			fmt.Println("  - k3d LoadBalancer HTTP / HTTPS / Edge mTLS:   127.0.0.1:8088 / 127.0.0.1:8443 / 127.0.0.1:7443")
			fmt.Println()
			fmt.Println("For disposable end-to-end smoke verification (torn down automatically on exit):")
			fmt.Println("  openmsp dev smoke")
			return nil
		},
	}
	devSmokeCmd := &cobra.Command{
		Use:   "smoke",
		Short: "Print disposable end-to-end k3d + Helm smoke verification command",
		RunE: func(_ *cobra.Command, _ []string) error {
			fmt.Println("OpenMSP v1.0.1 Disposable End-to-End Smoke Verification:")
			fmt.Println("  ./scripts/k3d-smoke.sh")
			fmt.Println()
			fmt.Println("Behavior:")
			fmt.Println("  - Builds all 5 images and provisions an ephemeral k3d cluster on randomized ports")
			fmt.Println("    (or a clearly labeled [DOCKER-FALLBACK] topology on hosts without /proc/sys/kernel/keys).")
			fmt.Println("  - Injects actual Helm-rendered environment variables and verifies nonzero Prometheus")
			fmt.Println("    fleet gauges, SCIM 2.0, On-Call, TMF v5, and Web CSP headers, then tears down on exit.")
			fmt.Println("  - For a persistent local stack that remains running, use: openmsp dev up")
			return nil
		},
	}
	devCmd.AddCommand(devUpCmd, devSmokeCmd)

	tenantsCmd := &cobra.Command{Use: "tenants", Short: "Inspect multi-tenant hierarchy and autonomy policies"}
	tenantsListCmd := &cobra.Command{
		Use:   "list",
		Short: "List authorized Provider and Client Organization tenants",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewPartyServiceClient(hc, serverURL, opt)
			res, err := c.ListAuthorizedTenants(cmd.Context(), connect.NewRequest(&v1.ListAuthorizedTenantsRequest{}))
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "TENANT ID\tNAME\tAUTONOMY TIER\tJIT LOCKBOX\tPROD CO-SIGN")
			for _, t := range res.Msg.Tenants {
				if t.AutonomyGovernance == nil {
					fmt.Fprintf(tw, "%s\t%s\t-\t-\t-\n", t.Id, t.DisplayName)
					continue
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%v\n",
					t.Id,
					t.DisplayName,
					t.DefaultAutonomyTier.String(),
					t.GetAutonomyGovernance().GetRequireJitForMsp(),
					t.GetAutonomyGovernance().GetRequireClientProductionSignoff(),
				)
			}
			for _, target := range res.Msg.JitTargets {
				if !target.Active {
					fmt.Fprintf(tw, "%s\t%s\t-\trequest access\t-\n", target.Id, target.DisplayName)
				}
			}
			return tw.Flush()
		},
	}
	tenantsCmd.AddCommand(tenantsListCmd)

	triageCmd := &cobra.Command{Use: "triage", Short: "Cross-tenant incident and service order triage"}
	triageListCmd := &cobra.Command{
		Use:   "list",
		Short: "List active work items ordered by priority",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewOperationsServiceClient(hc, serverURL, opt)
			res, err := c.ListWorkItems(cmd.Context(), connect.NewRequest(&v1.ListWorkItemsRequest{}))
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "KEY\tTENANT\tPRIO\tSTATE\tTITLE")
			for _, wi := range res.Msg.Items {
				fmt.Fprintf(tw, "%s\t%s\tP%d\t%s\t%s\n", wi.DisplayKey, wi.TenantId, wi.Priority, wi.LifecycleState, wi.Title)
			}
			return tw.Flush()
		},
	}
	triageCmd.AddCommand(triageListCmd)

	// =========================================================================
	// GitOps Blueprint-as-Code (`openmsp blueprint compile|lint|diff|apply|export`)
	// =========================================================================
	blueprintCmd := &cobra.Command{
		Use:   "blueprint",
		Short: "Compile, lint, diff, apply, and export GitOps Blueprints (.ts Effect Schema, .yaml, .json)",
	}

	var bpCompileFile, bpCompileOut string
	bpCompileCmd := &cobra.Command{
		Use:   "compile",
		Short: "Compile an Effect Schema .ts, .yaml, or .json Blueprint into canonical JSON + JCS SHA-256",
		RunE: func(cmd *cobra.Command, _ []string) error {
			spec, err := cli.LoadBlueprintManifest(cmd.Context(), bpCompileFile)
			if err != nil {
				return err
			}
			if err := cli.LintBlueprintManifest(spec); err != nil {
				return err
			}
			encoded, err := json.MarshalIndent(spec, "", "  ")
			if err != nil {
				return err
			}
			if strings.TrimSpace(bpCompileOut) != "" {
				if err := os.WriteFile(bpCompileOut, append(encoded, '\n'), 0o644); err != nil {
					return err
				}
				fmt.Printf("Compiled %s@v%d.%d -> %s (sha256=%s)\n", spec.Key, spec.MajorVersion, spec.MinorVersion, bpCompileOut, spec.ManifestSHA256)
				return nil
			}
			fmt.Println(string(encoded))
			return nil
		},
	}
	bpCompileCmd.Flags().StringVarP(&bpCompileFile, "file", "f", "", "Path to Blueprint (.ts, .yaml, .json)")
	bpCompileCmd.Flags().StringVarP(&bpCompileOut, "output", "o", "", "Optional output JSON path")
	_ = bpCompileCmd.MarkFlagRequired("file")

	var bpLintFile string
	bpLintCmd := &cobra.Command{
		Use:   "lint",
		Short: "Validate Blueprint JSON Schema Draft 2020-12 and CEL guards/routing/priority offline",
		RunE: func(cmd *cobra.Command, _ []string) error {
			spec, err := cli.LoadBlueprintManifest(cmd.Context(), bpLintFile)
			if err != nil {
				return err
			}
			if err := cli.LintBlueprintManifest(spec); err != nil {
				return err
			}
			fmt.Printf("OK: %s@v%d.%d passed JSON Schema Draft 2020-12 + CEL validation (sha256=%s)\n",
				spec.Key, spec.MajorVersion, spec.MinorVersion, spec.ManifestSHA256)
			return nil
		},
	}
	bpLintCmd.Flags().StringVarP(&bpLintFile, "file", "f", "", "Path to Blueprint (.ts, .yaml, .json)")
	_ = bpLintCmd.MarkFlagRequired("file")

	var bpDiffFile string
	var bpDiffFailOnDrift bool
	bpDiffCmd := &cobra.Command{
		Use:   "diff",
		Short: "Compute structural drift between a local Blueprint manifest and the live Control Plane",
		RunE: func(cmd *cobra.Command, _ []string) error {
			spec, err := cli.LoadBlueprintManifest(cmd.Context(), bpDiffFile)
			if err != nil {
				return err
			}
			if err := cli.LintBlueprintManifest(spec); err != nil {
				return err
			}
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewCatalogServiceClient(hc, serverURL, opt)
			remote, err := findRemoteBlueprint(cmd.Context(), c, spec.OwnerTenantID, spec.Key, spec.MajorVersion)
			if err != nil {
				return err
			}
			inSync, lines, err := cli.DiffBlueprintManifest(spec, remote)
			if err != nil {
				return err
			}
			for _, ln := range lines {
				fmt.Println(ln)
			}
			if !inSync && bpDiffFailOnDrift {
				return fmt.Errorf("drift detected on blueprint %s@v%d", spec.Key, spec.MajorVersion)
			}
			return nil
		},
	}
	bpDiffCmd.Flags().StringVarP(&bpDiffFile, "file", "f", "", "Path to Blueprint (.ts, .yaml, .json)")
	bpDiffCmd.Flags().BoolVar(&bpDiffFailOnDrift, "exit-code", false, "Return non-zero exit code if drift is detected")
	_ = bpDiffCmd.MarkFlagRequired("file")

	var bpApplyFile, bpApplySourceRef string
	var bpApplyUnmanaged, bpApplyBreakLock bool
	runBlueprintApply := func(ctx context.Context, file string, gitopsManaged, breakLock bool, sourceRef string) error {
		spec, err := cli.LoadBlueprintManifest(ctx, file)
		if err != nil {
			return err
		}
		if err := cli.LintBlueprintManifest(spec); err != nil {
			return err
		}
		reqMsg, err := cli.ToApplyBlueprintRequest(spec, gitopsManaged && !breakLock, sourceRef)
		if err != nil {
			return err
		}
		opt, err := clientOpts(ctx)
		if err != nil {
			return err
		}
		c := openmspv1connect.NewCatalogServiceClient(hc, serverURL, opt)
		if breakLock {
			editions, err := remoteEditions(ctx, c, reqMsg.OwnerTenantId, reqMsg.Key, reqMsg.MajorVersion)
			if err != nil {
				return err
			}
			reqMsg.ReleaseGitopsLocks = make(map[string]string)
			for _, bp := range editions {
				if bp.GitopsManaged {
					reqMsg.ReleaseGitopsLocks[bp.Id] = bp.GitopsManifestSha256
				}
			}
			if len(reqMsg.ReleaseGitopsLocks) == 0 {
				return fmt.Errorf("no GitOps lock for %s v%d", reqMsg.Key, reqMsg.MajorVersion)
			}
		}
		reqMsg.IdempotencyKey = id.NewV7()
		res, err := c.ApplyBlueprint(ctx, connect.NewRequest(reqMsg))
		if err != nil {
			return err
		}
		bp := res.Msg.Blueprint
		fmt.Printf("Applied blueprint %s@v%d.%d (id=%s, gitops_managed=%v, sha256=%s, audit_entry_hash=%s)\n",
			bp.Key, bp.MajorVersion, bp.MinorVersion, bp.Id, bp.GitopsManaged, bp.GitopsManifestSha256, res.Msg.GetAuditSeal().GetEntryHash())
		return nil
	}

	bpApplyCmd := &cobra.Command{
		Use:   "apply",
		Short: "Compile, lint, and apply a GitOps-managed Blueprint to CatalogService with Layer-1 drift lock",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runBlueprintApply(cmd.Context(), bpApplyFile, !bpApplyUnmanaged, bpApplyBreakLock, bpApplySourceRef)
		},
	}
	bpApplyCmd.Flags().StringVarP(&bpApplyFile, "file", "f", "", "Path to Blueprint (.ts, .yaml, .json)")
	bpApplyCmd.Flags().StringVar(&bpApplySourceRef, "source-ref", "", "Git repository/commit source ref recorded on the Blueprint")
	bpApplyCmd.Flags().BoolVar(&bpApplyUnmanaged, "unmanaged", false, "Apply without enabling the server-side GitOps drift lock")
	bpApplyCmd.Flags().BoolVar(&bpApplyBreakLock, "break-gitops-lock", false, "Release all GitOps locks for this owner, key and major and apply the manifest as unmanaged (MSP lead only)")
	_ = bpApplyCmd.MarkFlagRequired("file")

	var bpExportKey, bpExportTenant, bpExportFormat, bpExportOut string
	var bpExportMajor int32
	bpExportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export a live Control-Plane Blueprint to canonical YAML or JSON",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewCatalogServiceClient(hc, serverURL, opt)
			remote, err := findRemoteBlueprint(cmd.Context(), c, bpExportTenant, bpExportKey, bpExportMajor)
			if err != nil {
				return err
			}
			if remote == nil {
				return fmt.Errorf("blueprint %s@v%d not found", bpExportKey, bpExportMajor)
			}
			raw, err := cli.ExportBlueprintManifest(remote, bpExportFormat)
			if err != nil {
				return err
			}
			if strings.TrimSpace(bpExportOut) != "" {
				return os.WriteFile(bpExportOut, raw, 0o644)
			}
			fmt.Print(string(raw))
			if len(raw) > 0 && raw[len(raw)-1] != '\n' {
				fmt.Println()
			}
			return nil
		},
	}
	bpExportCmd.Flags().StringVar(&bpExportKey, "key", "", "Blueprint key to export")
	bpExportCmd.Flags().Int32Var(&bpExportMajor, "major", 1, "Blueprint major version")
	bpExportCmd.Flags().StringVar(&bpExportTenant, "tenant", "", "Optional owner tenant ID")
	bpExportCmd.Flags().StringVar(&bpExportFormat, "format", "yaml", "Output format (yaml | json)")
	bpExportCmd.Flags().StringVarP(&bpExportOut, "output", "o", "", "Optional output file path")
	_ = bpExportCmd.MarkFlagRequired("key")

	blueprintCmd.AddCommand(bpCompileCmd, bpLintCmd, bpDiffCmd, bpApplyCmd, bpExportCmd)

	// Top-level `openmsp apply -f ...` alias preserved for ergonomic scripting
	var legacyBlueprintFile string
	applyCmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply a declarative Blueprint (.ts, .yaml, .json) to CatalogService",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runBlueprintApply(cmd.Context(), legacyBlueprintFile, true, false, "")
		},
	}
	applyCmd.Flags().StringVarP(&legacyBlueprintFile, "file", "f", "", "Path to Blueprint manifest")
	_ = applyCmd.MarkFlagRequired("file")

	// =========================================================================
	// Ticket-Verified & Customer Lockbox JIT Break-Glass (`openmsp jit request|approve|revoke`)
	// =========================================================================
	jitCmd := &cobra.Command{Use: "jit", Short: "Ticket-verified & Customer Lockbox JIT break-glass access"}

	var jitKey string
	jitCmd.PersistentFlags().StringVar(&jitKey, "idempotency-key", "", "Use the same key and arguments to retry a timed-out request, decision or revocation")

	var jitTenant, jitTicket, jitReason string
	var jitDuration int32
	jitReqCmd := &cobra.Command{
		Use:   "request",
		Short: "Request time-boxed JIT elevation into a restricted client tenant",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewPartyServiceClient(hc, serverURL, opt)
			res, err := c.RequestJitElevation(cmd.Context(), connect.NewRequest(&v1.RequestJitElevationRequest{
				IdempotencyKey:     commandKey(jitKey),
				TenantId:           jitTenant,
				VerifiedWorkItemId: jitTicket,
				DurationSeconds:    jitDuration,
				Justification:      jitReason,
			}))
			if err != nil {
				return err
			}
			expStr := "pending_lockbox"
			if res.Msg.ExpiresAt != nil && res.Msg.ExpiresAt.IsValid() {
				expStr = res.Msg.ExpiresAt.AsTime().UTC().Format(time.RFC3339)
			}
			fmt.Printf("JIT Grant State: %s (tenant=%s, pending_approval_id=%s, expires=%s, audit_hash=%s)\n",
				res.Msg.State.String(), res.Msg.TenantId, res.Msg.PendingApprovalRequestId, expStr, res.Msg.GetAuditSeal().GetEntryHash())
			return nil
		},
	}
	jitReqCmd.Flags().StringVar(&jitTenant, "tenant", "", "Target tenant ID")
	jitReqCmd.Flags().StringVar(&jitTicket, "ticket", "", "Active ticket key, ticket ID or alarm ID")
	jitReqCmd.Flags().StringVar(&jitReason, "reason", "", "Forensic justification recorded in tamper-evident ledger")
	jitReqCmd.Flags().Int32Var(&jitDuration, "duration", 1800, "Elevation duration in seconds")
	_ = jitReqCmd.MarkFlagRequired("tenant")
	_ = jitReqCmd.MarkFlagRequired("ticket")
	_ = jitReqCmd.MarkFlagRequired("reason")

	var jitApproveTenant, jitApprovalID, jitApproveReason, jitExpectedSHA string
	var jitApproveDecision, jitInteractiveConfirm bool
	jitApproveCmd := &cobra.Command{
		Use:   "approve",
		Short: "Approve or reject a pending Customer Lockbox / peer JIT quorum request",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			ic := openmspv1connect.NewIntelligenceServiceClient(hc, serverURL, opt)
			expectedSHA := strings.TrimSpace(jitExpectedSHA)
			if expectedSHA == "" {
				got, gErr := ic.GetApprovalRequest(cmd.Context(), connect.NewRequest(&v1.GetApprovalRequestRequest{
					TenantId:          jitApproveTenant,
					ApprovalRequestId: jitApprovalID,
				}))
				if gErr != nil {
					return gErr
				}
				apr := got.Msg.GetApproval()
				if apr == nil {
					return errors.New("approval request not found")
				}
				fmt.Fprintf(os.Stderr, "Approval Request Summary:\n  ID:          %s\n  Tenant:      %s\n  Tool/Action: %s\n  Target URIs: %s\n  Payload:     %s\n  JCS SHA-256: %s\n",
					apr.GetId(), apr.GetTenantId(), apr.GetMcpToolName(), strings.Join(apr.GetTargetResourceUris(), ", "), apr.GetCurrentPayloadJson(), apr.GetCurrentPayloadJcsSha256())
				if !jitInteractiveConfirm || !isInteractiveStdin() {
					return fmt.Errorf("--expected-sha256 is required to prevent TOCTOU payload swaps (pass --expected-sha256 %s after verifying the payload above, or run interactively with --interactive-confirm)", apr.GetCurrentPayloadJcsSha256())
				}
				choice := "APPROVE"
				if !jitApproveDecision {
					choice = "REJECT"
				}
				fmt.Fprintf(os.Stderr, "Type %s to submit this decision. ", choice)
				line, rErr := bufio.NewReader(os.Stdin).ReadString('\n')
				if rErr != nil || strings.TrimSpace(line) != choice {
					return errors.New("interactive approval confirmation aborted")
				}
				expectedSHA = apr.GetCurrentPayloadJcsSha256()
			}
			reason := strings.TrimSpace(jitApproveReason)
			if reason == "" {
				return errors.New("--reason is required for a temporary access decision")
			}
			res, err := ic.DecideApprovalRequest(cmd.Context(), connect.NewRequest(&v1.DecideApprovalRequestRequest{
				IdempotencyKey:           commandKey(jitKey),
				TenantId:                 jitApproveTenant,
				ApprovalRequestId:        jitApprovalID,
				ExpectedPayloadJcsSha256: expectedSHA,
				Approved:                 jitApproveDecision,
				DecisionReason:           reason,
			}))
			if err != nil {
				return err
			}
			fmt.Printf("Approval %s -> status=%s quorum_satisfied=%v audit_hash=%s\n",
				jitApprovalID, res.Msg.GetApproval().GetStatus(), res.Msg.QuorumFullySatisfied, res.Msg.GetAuditSeal().GetEntryHash())
			return nil
		},
	}
	jitApproveCmd.Flags().StringVar(&jitApproveTenant, "tenant", "", "Target tenant ID")
	jitApproveCmd.Flags().StringVar(&jitApprovalID, "approval-id", "", "Pending approval_request_id")
	jitApproveCmd.Flags().StringVar(&jitExpectedSHA, "expected-sha256", "", "Expected JCS payload SHA-256 (required unless --interactive-confirm is used on a TTY)")
	jitApproveCmd.Flags().BoolVar(&jitInteractiveConfirm, "interactive-confirm", false, "Prompt interactively on a TTY after displaying the payload summary and JCS SHA-256")
	jitApproveCmd.Flags().BoolVar(&jitApproveDecision, "approved", true, "Set --approved=false to reject")
	jitApproveCmd.Flags().StringVar(&jitApproveReason, "reason", "", "Reason for approving or rejecting the request")
	_ = jitApproveCmd.MarkFlagRequired("tenant")
	_ = jitApproveCmd.MarkFlagRequired("approval-id")
	_ = jitApproveCmd.MarkFlagRequired("reason")

	var jitRevokeTenant string
	jitRevokeCmd := &cobra.Command{
		Use:   "revoke",
		Short: "Revoke your temporary access (client administrators revoke all active grants in their tenant)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewPartyServiceClient(hc, serverURL, opt)
			res, err := c.RevokeJitElevation(cmd.Context(), connect.NewRequest(&v1.RevokeJitElevationRequest{
				IdempotencyKey: commandKey(jitKey),
				TenantId:       jitRevokeTenant,
			}))
			if err != nil {
				return err
			}
			fmt.Printf("JIT Elevation Revoked (tenant=%s, audit_hash=%s)\n", jitRevokeTenant, res.Msg.GetAuditSeal().GetEntryHash())
			return nil
		},
	}
	jitRevokeCmd.Flags().StringVar(&jitRevokeTenant, "tenant", "", "Target tenant ID")
	_ = jitRevokeCmd.MarkFlagRequired("tenant")

	jitCmd.AddCommand(jitReqCmd, jitApproveCmd, jitRevokeCmd)

	// =========================================================================
	// WORM Merkle Audit Chain Verification (`openmsp audit verify|seal-anchor|proof`)
	// =========================================================================
	var auditTenant string
	var proofSeq int64
	auditCmd := &cobra.Command{Use: "audit", Short: "Tamper-evident RFC-8785 JCS, OpenBao HMAC & S3 WORM RFC-6962 Merkle audit tools"}
	verifyMerkleProofClientSide := func(p *v1.GetMerkleProofResponse) error {
		if p == nil || p.Anchor == nil {
			return errors.New("server returned empty Merkle proof or anchor")
		}
		if !p.ProofVerified || !p.WormObjectVerified {
			return fmt.Errorf("server reported Merkle inclusion proof failure (proof_verified=%v, worm_verified=%v)",
				p.ProofVerified, p.WormObjectVerified)
		}
		fromSeq := p.Anchor.FromSeq
		toSeq := p.Anchor.ToSeq
		if fromSeq < 1 || toSeq < fromSeq || p.TenantSeq < fromSeq || p.TenantSeq > toSeq {
			return fmt.Errorf("Merkle proof sequence %d outside anchor range [%d, %d]", p.TenantSeq, fromSeq, toSeq)
		}
		expectedLeafHex, lErr := audit.MerkleLeafHash(p.EntryHashSha256)
		if lErr != nil {
			return fmt.Errorf("compute client-side RFC-6962 leaf hash: %w", lErr)
		}
		if !strings.EqualFold(expectedLeafHex, strings.TrimSpace(p.LeafHashSha256)) {
			return fmt.Errorf("client-side RFC-6962 leaf hash mismatch (expected %s, got %s)", expectedLeafHex, p.LeafHashSha256)
		}
		steps := make([]audit.ProofStep, len(p.ProofPath))
		for i, st := range p.ProofPath {
			steps[i] = audit.ProofStep{
				SiblingHashSHA256: st.GetSiblingHashSha256(),
				SiblingIsLeft:     st.GetSiblingIsLeft(),
			}
		}
		leafIdx := p.TenantSeq - fromSeq
		treeSize := toSeq - fromSeq + 1
		if !audit.VerifyInclusionProofAt(p.EntryHashSha256, p.Anchor.MerkleRootSha256, leafIdx, treeSize, steps) {
			return fmt.Errorf("client-side RFC-6962 VerifyInclusionProofAt failed for seq=%d (leaf=%d/%d)", p.TenantSeq, leafIdx, treeSize)
		}
		return nil
	}

	isTransientAuditVerificationErr := func(err error) bool {
		if err == nil {
			return false
		}
		switch connect.CodeOf(err) {
		case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeAborted, connect.CodeResourceExhausted:
			return true
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return true
		}
		var netErr net.Error
		if errors.As(err, &netErr) {
			return true
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return true
		}
		lower := strings.ToLower(err.Error())
		for _, marker := range []string{
			"storage unavailable",
			"verification unavailable",
			"object store",
			"temporarily unavailable",
			"connection refused",
			"connection reset",
			"i/o timeout",
			"context deadline exceeded",
			"concurrent seal",
		} {
			if strings.Contains(lower, marker) {
				return true
			}
		}
		return false
	}

	classifyAuditVerificationErr := func(action string, err error) error {
		if isTransientAuditVerificationErr(err) {
			return fmt.Errorf("verification unavailable / transient storage error during %s (no cryptographic tampering determined): %w", action, err)
		}
		return fmt.Errorf("audit %s failed before cryptographic verification completed (no cryptographic tampering determined): %w", action, err)
	}

	auditVerifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Cryptographically verify a tenant's SHA-256 hash chain, OpenBao Transit HMACs, and S3 Object Lock WORM Merkle anchors",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewAuditServiceClient(hc, serverURL, opt)
			res, err := c.VerifyAuditChain(cmd.Context(), connect.NewRequest(&v1.VerifyAuditChainRequest{
				TenantId: auditTenant,
			}))
			if err != nil {
				return classifyAuditVerificationErr("VerifyAuditChain", err)
			}
			if res == nil || res.Msg == nil {
				return errors.New("verification unavailable / transient storage error: empty VerifyAuditChain response (no cryptographic tampering determined)")
			}
			fmt.Printf("Tenant: %s | Chain Intact: %v | OpenBao HMACs Verified: %v | Entries Verified: %d | WORM Anchors Verified: %v | Anchors Checked: %d\n",
				auditTenant,
				res.Msg.ChainIntact,
				res.Msg.OpenbaoHmacsVerified,
				res.Msg.VerifiedEntryCount,
				res.Msg.WormAnchorsVerified,
				res.Msg.VerifiedAnchorCount,
			)
			if !res.Msg.ChainIntact || !res.Msg.OpenbaoHmacsVerified {
				return fmt.Errorf("cryptographic tampering detected in audit_ledger at sequence %d (chain_intact=%v, openbao_hmacs_verified=%v)",
					res.Msg.FirstCorruptedSeq, res.Msg.ChainIntact, res.Msg.OpenbaoHmacsVerified)
			}
			if !res.Msg.WormAnchorsVerified {
				return fmt.Errorf("cryptographic tampering or missing WORM proof bundle detected on Merkle anchor id=%d", res.Msg.CorruptedAnchorId)
			}
			if res.Msg.VerifiedAnchorCount > 0 && res.Msg.VerifiedEntryCount > 0 {
				proofRes, pErr := c.GetMerkleProof(cmd.Context(), connect.NewRequest(&v1.GetMerkleProofRequest{
					TenantId:  auditTenant,
					TenantSeq: 1,
				}))
				if pErr != nil {
					return classifyAuditVerificationErr("GetMerkleProof(seq=1)", pErr)
				}
				if cErr := verifyMerkleProofClientSide(proofRes.Msg); cErr != nil {
					return fmt.Errorf("RFC-6962 Merkle inclusion proof failed for seq=1: %w", cErr)
				}
			}
			return nil
		},
	}
	auditVerifyCmd.Flags().StringVar(&auditTenant, "tenant", id.DemoTenantFjordBankID, "Tenant UUID or slug to verify")

	var sealKey, sealTenant string
	auditSealCmd := &cobra.Command{
		Use:   "seal-anchor",
		Short: "Seal one batch of audit entries in immutable storage",
		RunE: func(cmd *cobra.Command, _ []string) error {
			sealTenant = strings.TrimSpace(sealTenant)
			if sealTenant == "" {
				return errors.New("--tenant must be a tenant UUID or slug")
			}
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewAuditServiceClient(hc, serverURL, opt)
			res, err := c.SealMerkleAnchor(cmd.Context(), connect.NewRequest(&v1.SealMerkleAnchorRequest{
				IdempotencyKey: commandKey(sealKey),
				TenantId:       sealTenant,
			}))
			if err != nil {
				return err
			}
			a := res.Msg.Anchor
			if res.Msg.NoUnanchoredEntries && a == nil {
				fmt.Printf("Tenant %s had no entries waiting to be sealed when this request ran.\n", sealTenant)
				return nil
			}
			if res.Msg.NoUnanchoredEntries || a.GetId() <= 0 || a.TenantId == "" || a.FromSeq <= 0 || a.ToSeq < a.FromSeq || id.IsUUID(sealTenant) && !strings.EqualFold(a.TenantId, sealTenant) {
				return errors.New("inconsistent seal receipt. Retry with the same idempotency key")
			}
			fmt.Printf("Tenant %s sealed batch %d, entries %d–%d, root=%s uri=%s\n", a.TenantId,
				a.Id, a.FromSeq, a.ToSeq, a.MerkleRootSha256, a.WormObjectUri)
			return nil
		},
	}
	auditSealCmd.Flags().StringVar(&sealKey, "idempotency-key", "", "Reuse this key and tenant to recover the original batch after a lost reply")
	auditSealCmd.Flags().StringVar(&sealTenant, "tenant", "", "Tenant UUID or slug to anchor")
	_ = auditSealCmd.MarkFlagRequired("tenant")

	auditProofCmd := &cobra.Command{
		Use:   "proof",
		Short: "Fetch and verify the RFC-6962 WORM Merkle inclusion proof for a specific tenant_seq",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewAuditServiceClient(hc, serverURL, opt)
			res, err := c.GetMerkleProof(cmd.Context(), connect.NewRequest(&v1.GetMerkleProofRequest{
				TenantId:  auditTenant,
				TenantSeq: proofSeq,
			}))
			if err != nil {
				return classifyAuditVerificationErr("GetMerkleProof", err)
			}
			p := res.Msg
			clientErr := verifyMerkleProofClientSide(p)
			clientOK := clientErr == nil
			fmt.Printf("Seq: %d | Anchor: #%d [%d..%d] | Hops: %d | Proof Verified: %v | WORM Verified: %v | Root: %s\n",
				p.TenantSeq, p.GetAnchor().GetId(), p.GetAnchor().GetFromSeq(), p.GetAnchor().GetToSeq(),
				len(p.ProofPath), p.ProofVerified && clientOK, p.WormObjectVerified, p.GetAnchor().GetMerkleRootSha256())
			if clientErr != nil {
				return clientErr
			}
			return nil
		},
	}
	auditProofCmd.Flags().StringVar(&auditTenant, "tenant", id.DemoTenantFjordBankID, "Tenant UUID or slug")
	auditProofCmd.Flags().Int64Var(&proofSeq, "seq", 1, "Audit ledger tenant_seq to verify")

	auditCmd.AddCommand(auditVerifyCmd, auditSealCmd, auditProofCmd)

	rootCmd.AddCommand(devCmd, tenantsCmd, triageCmd, blueprintCmd, applyCmd, jitCmd, auditCmd)
	if err := rootCmd.ExecuteContext(context.Background()); err != nil {
		os.Exit(1)
	}
}
