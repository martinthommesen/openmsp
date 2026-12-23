package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/spf13/cobra"
)

func resolveBearerToken(ctx context.Context, serverURL, explicitToken, actorID, actorRole, boundTenant string) (string, error) {
	if tok := strings.TrimSpace(explicitToken); tok != "" {
		return tok, nil
	}
	if envTok := strings.TrimSpace(os.Getenv("OPENMSP_AUTH_TOKEN")); envTok != "" {
		return envTok, nil
	}
	// In k3d-dev mode, exchange persona parameters against `/auth/dev/token` for a real signed EdDSA JWT!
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
	resp, err := http.DefaultClient.Do(req)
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

func main() {
	var (
		serverURL   string
		authToken   string
		actorID     string
		actorRole   string
		actorTenant string
	)

	defaultURL := os.Getenv("OPENMSP_SERVER_URL")
	if defaultURL == "" {
		defaultURL = "http://localhost:8080"
	}

	clientOpts := func(ctx context.Context) (connect.ClientOption, error) {
		jwt, err := resolveBearerToken(ctx, serverURL, authToken, actorID, actorRole, actorTenant)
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
		Use:   "openmsp",
		Short: "OpenMSP Operator, GitOps Blueprint, JIT Lockbox & Audit Verification CLI",
	}
	rootCmd.PersistentFlags().StringVar(&serverURL, "server", defaultURL, "OpenMSP Control Plane URL")
	rootCmd.PersistentFlags().StringVar(&authToken, "token", "", "OIDC Bearer JWT (or set OPENMSP_AUTH_TOKEN; auto-mints signed dev JWT in k3d-dev)")
	rootCmd.PersistentFlags().StringVar(&actorID, "actor", id.DemoActorAstridID, "Dev persona actor UUID (used only when minting k3d-dev JWT)")
	rootCmd.PersistentFlags().StringVar(&actorRole, "role", "msp_operator", "Dev persona role (msp_operator | msp_lead | client_approver | compliance_auditor)")
	rootCmd.PersistentFlags().StringVar(&actorTenant, "bound-tenant", "", "Bound tenant ID for client_* dev JWTs")

	devCmd := &cobra.Command{Use: "dev", Short: "Local k3d + Tilt developer cluster helpers"}
	devUpCmd := &cobra.Command{
		Use:   "up",
		Short: "Print canonical k3d + Tilt in-cluster startup sequence",
		RunE: func(_ *cobra.Command, _ []string) error {
			fmt.Println("OpenMSP Canonical Dev Environment:")
			fmt.Println("  1. k3d cluster create --config deploy/k3d/k3d-cluster.yaml")
			fmt.Println("  2. tilt up")
			fmt.Println("  3. Control Plane ConnectRPC & TMF v5: http://localhost:8080")
			fmt.Println("  4. Operator Console & Client Portal:  http://localhost:5173")
			return nil
		},
	}
	devCmd.AddCommand(devUpCmd)

	tenantsCmd := &cobra.Command{Use: "tenants", Short: "Inspect multi-tenant hierarchy and autonomy policies"}
	tenantsListCmd := &cobra.Command{
		Use:   "list",
		Short: "List authorized Provider and Client Organization tenants",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewPartyServiceClient(http.DefaultClient, serverURL, opt)
			res, err := c.ListAuthorizedTenants(cmd.Context(), connect.NewRequest(&v1.ListAuthorizedTenantsRequest{}))
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "TENANT ID\tNAME\tAUTONOMY TIER\tJIT LOCKBOX\tPROD CO-SIGN")
			for _, t := range res.Msg.Tenants {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%v\n",
					t.Id,
					t.DisplayName,
					t.DefaultAutonomyTier.String(),
					t.GetAutonomyGovernance().GetRequireJitForMsp(),
					t.GetAutonomyGovernance().GetRequireClientProductionSignoff(),
				)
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
			c := openmspv1connect.NewOperationsServiceClient(http.DefaultClient, serverURL, opt)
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

	var blueprintFile string
	applyCmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply a declarative Blueprint JSON manifest to CatalogService",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(blueprintFile)
			if err != nil {
				return err
			}
			var payload struct {
				Key                     string `json:"key"`
				MajorVersion            int32  `json:"major_version"`
				MinorVersion            int32  `json:"minor_version"`
				Title                   string `json:"title"`
				Description             string `json:"description"`
				JsonSchema              string `json:"json_schema"`
				FulfillmentWorkflowName string `json:"fulfillment_workflow_name"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				return fmt.Errorf("parse blueprint manifest: %w", err)
			}
			c := openmspv1connect.NewCatalogServiceClient(http.DefaultClient, serverURL, opt)
			res, err := c.ApplyBlueprint(cmd.Context(), connect.NewRequest(&v1.ApplyBlueprintRequest{
				Key:                     payload.Key,
				MajorVersion:            payload.MajorVersion,
				MinorVersion:            payload.MinorVersion,
				Kind:                    v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
				Status:                  v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
				Title:                   payload.Title,
				Description:             payload.Description,
				JsonSchema:              payload.JsonSchema,
				FulfillmentWorkflowName: payload.FulfillmentWorkflowName,
				MaxAutonomyTier:         v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
			}))
			if err != nil {
				return err
			}
			fmt.Printf("Applied blueprint %s (id=%s, audit_entry_hash=%s)\n",
				res.Msg.Blueprint.Key, res.Msg.Blueprint.Id, res.Msg.GetAuditSeal().GetEntryHash())
			return nil
		},
	}
	applyCmd.Flags().StringVarP(&blueprintFile, "file", "f", "", "Path to Blueprint JSON manifest")
	_ = applyCmd.MarkFlagRequired("file")

	var jitTenant, jitTicket, jitReason string
	var jitDuration int32
	jitCmd := &cobra.Command{Use: "jit", Short: "Ticket-verified & Customer Lockbox JIT break-glass access"}
	jitReqCmd := &cobra.Command{
		Use:   "request",
		Short: "Request time-boxed JIT elevation into a restricted client tenant",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewPartyServiceClient(http.DefaultClient, serverURL, opt)
			res, err := c.RequestJitElevation(cmd.Context(), connect.NewRequest(&v1.RequestJitElevationRequest{
				TenantId:           jitTenant,
				VerifiedWorkItemId: jitTicket,
				DurationSeconds:    jitDuration,
				Justification:      jitReason,
			}))
			if err != nil {
				return err
			}
			fmt.Printf("JIT Grant State: %s (tenant=%s, expires=%s, audit_hash=%s)\n",
				res.Msg.State.String(), res.Msg.TenantId, res.Msg.ExpiresAt.AsTime().Format("15:04:05Z"), res.Msg.GetAuditSeal().GetEntryHash())
			return nil
		},
	}
	jitReqCmd.Flags().StringVar(&jitTenant, "tenant", "", "Target tenant ID")
	jitReqCmd.Flags().StringVar(&jitTicket, "ticket", "", "Verified ticket or incident key")
	jitReqCmd.Flags().StringVar(&jitReason, "reason", "", "Forensic justification recorded in tamper-evident ledger")
	jitReqCmd.Flags().Int32Var(&jitDuration, "duration", 1800, "Elevation duration in seconds")
	_ = jitReqCmd.MarkFlagRequired("tenant")
	_ = jitReqCmd.MarkFlagRequired("ticket")
	_ = jitReqCmd.MarkFlagRequired("reason")
	jitCmd.AddCommand(jitReqCmd)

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

	auditVerifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Cryptographically verify a tenant's SHA-256 hash chain, OpenBao Transit HMACs, and S3 Object Lock WORM Merkle anchors",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewAuditServiceClient(http.DefaultClient, serverURL, opt)
			res, err := c.VerifyAuditChain(cmd.Context(), connect.NewRequest(&v1.VerifyAuditChainRequest{
				TenantId: auditTenant,
			}))
			if err != nil {
				return err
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
				return fmt.Errorf("tampering detected in audit_ledger at sequence %d", res.Msg.FirstCorruptedSeq)
			}
			if !res.Msg.WormAnchorsVerified {
				return fmt.Errorf("tampering or missing WORM proof bundle detected on Merkle anchor id=%d", res.Msg.CorruptedAnchorId)
			}
			// If at least one WORM anchor exists, independently verify client-side RFC-6962 inclusion proofs!
			if res.Msg.VerifiedAnchorCount > 0 && res.Msg.VerifiedEntryCount > 0 {
				proofRes, pErr := c.GetMerkleProof(cmd.Context(), connect.NewRequest(&v1.GetMerkleProofRequest{
					TenantId:  auditTenant,
					TenantSeq: 1,
				}))
				if pErr != nil {
					return fmt.Errorf("fetch RFC-6962 Merkle inclusion proof for seq=1: %w", pErr)
				}
				if cErr := verifyMerkleProofClientSide(proofRes.Msg); cErr != nil {
					return fmt.Errorf("RFC-6962 Merkle inclusion proof failed for seq=1: %w", cErr)
				}
			}
			return nil
		},
	}
	auditVerifyCmd.Flags().StringVar(&auditTenant, "tenant", id.DemoTenantFjordBankID, "Tenant UUID or slug to verify")

	auditSealCmd := &cobra.Command{
		Use:   "seal-anchor",
		Short: "Seal unanchored audit_ledger entries into an OpenBao-signed RFC-6962 S3 Object Lock WORM Merkle anchor",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewAuditServiceClient(http.DefaultClient, serverURL, opt)
			res, err := c.SealMerkleAnchor(cmd.Context(), connect.NewRequest(&v1.SealMerkleAnchorRequest{
				TenantId: auditTenant,
			}))
			if err != nil {
				return err
			}
			if res.Msg.NoUnanchoredEntries || res.Msg.Anchor == nil {
				fmt.Printf("Tenant %s: all audit_ledger entries are already anchored in WORM storage\n", auditTenant)
				return nil
			}
			a := res.Msg.Anchor
			fmt.Printf("Sealed WORM Merkle Anchor id=%d range=[%d..%d] root=%s uri=%s\n",
				a.Id, a.FromSeq, a.ToSeq, a.MerkleRootSha256, a.WormObjectUri)
			return nil
		},
	}
	auditSealCmd.Flags().StringVar(&auditTenant, "tenant", id.DemoTenantFjordBankID, "Tenant UUID or slug to anchor")

	auditProofCmd := &cobra.Command{
		Use:   "proof",
		Short: "Fetch and verify the RFC-6962 WORM Merkle inclusion proof for a specific tenant_seq",
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := clientOpts(cmd.Context())
			if err != nil {
				return err
			}
			c := openmspv1connect.NewAuditServiceClient(http.DefaultClient, serverURL, opt)
			res, err := c.GetMerkleProof(cmd.Context(), connect.NewRequest(&v1.GetMerkleProofRequest{
				TenantId:  auditTenant,
				TenantSeq: proofSeq,
			}))
			if err != nil {
				return err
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

	rootCmd.AddCommand(devCmd, tenantsCmd, triageCmd, applyCmd, jitCmd, auditCmd)
	if err := rootCmd.ExecuteContext(context.Background()); err != nil {
		os.Exit(1)
	}
}
