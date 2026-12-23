package authz

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	pb "github.com/authzed/authzed-go/proto/authzed/api/v1"
	authzed "github.com/authzed/authzed-go/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/structpb"
)

type bearerTokenCreds struct {
	token    string
	insecure bool
}

func (c bearerTokenCreds) GetRequestMetadata(_ context.Context, _ ...string) (map[string]string, error) {
	return map[string]string{
		"authorization": "Bearer " + c.token,
	}, nil
}

func (c bearerTokenCreds) RequireTransportSecurity() bool {
	return !c.insecure
}

type SpiceDBConfig struct {
	Endpoint      string
	PresharedKey  string
	Insecure      bool
	TLSCACertFile string
}

// SpiceDBEngine implements `Engine` over real SpiceDB gRPC v1 (`PermissionsService` + `SchemaService`)
// enforcing `at_least_as_fresh(zed_token)` on reads and `fully_consistent` on mutations,
// JIT Break-Glass grants/revocations, and OPA/Four-Eyes Quorum gates.
type SpiceDBEngine struct {
	client     *authzed.Client
	connCloser io.Closer
	lastZed    atomic.Value // stores string
}

func NewSpiceDBEngine(cfg SpiceDBConfig) (*SpiceDBEngine, error) {
	endpoint := strings.TrimSpace(cfg.Endpoint)
	psk := strings.TrimSpace(cfg.PresharedKey)
	if endpoint == "" || psk == "" {
		return nil, errors.New("authz: SpiceDB Endpoint and PresharedKey are required")
	}

	var opts []grpc.DialOption
	if cfg.Insecure {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if caFile := strings.TrimSpace(cfg.TLSCACertFile); caFile != "" {
			pemBytes, err := os.ReadFile(caFile)
			if err != nil {
				return nil, fmt.Errorf("read SpiceDB TLS CA cert %q: %w", caFile, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("failed to parse SpiceDB TLS CA PEM %q", caFile)
			}
			tlsCfg.RootCAs = pool
		}
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	}
	opts = append(opts, grpc.WithPerRPCCredentials(bearerTokenCreds{
		token:    psk,
		insecure: cfg.Insecure,
	}))

	client, err := authzed.NewClient(endpoint, opts...)
	if err != nil {
		return nil, fmt.Errorf("dial SpiceDB %q: %w", endpoint, err)
	}
	eng := &SpiceDBEngine{
		client:     client,
		connCloser: client,
	}
	eng.lastZed.Store("")
	return eng, nil
}

func (s *SpiceDBEngine) recordZed(tok string) string {
	if tok != "" {
		s.lastZed.Store(tok)
	}
	return tok
}

func (s *SpiceDBEngine) LatestZedToken() string {
	if v, ok := s.lastZed.Load().(string); ok {
		return v
	}
	return ""
}

func (s *SpiceDBEngine) Close() error {
	if s.connCloser != nil {
		return s.connCloser.Close()
	}
	return nil
}

func (s *SpiceDBEngine) WriteSchema(ctx context.Context, schemaZed string) error {
	resp, err := s.client.WriteSchema(ctx, &pb.WriteSchemaRequest{
		Schema: schemaZed,
	})
	if err != nil {
		return fmt.Errorf("spicedb WriteSchema: %w", err)
	}
	if resp.GetWrittenAt() != nil {
		s.recordZed(resp.GetWrittenAt().GetToken())
	}
	return nil
}

func toProtoRelationship(r Relationship) (*pb.Relationship, error) {
	var caveat *pb.ContextualizedCaveat
	if r.CaveatName != "" {
		var ctxStruct *structpb.Struct
		if r.CaveatName == "jit_window_active" {
			var err error
			ctxStruct, err = structpb.NewStruct(map[string]any{
				"expires_at":             r.JITExpiresAt.UTC().Format(time.RFC3339Nano),
				"max_allowed_expires_at": r.JITMaxAllowedAt.UTC().Format(time.RFC3339Nano),
				"verified_work_item_id":  strings.TrimSpace(r.JITVerifiedWorkItem),
			})
			if err != nil {
				return nil, err
			}
		}
		caveat = &pb.ContextualizedCaveat{
			CaveatName: r.CaveatName,
			Context:    ctxStruct,
		}
	}
	return &pb.Relationship{
		Resource: &pb.ObjectReference{
			ObjectType: r.ResourceType,
			ObjectId:   r.ResourceID,
		},
		Relation: r.Relation,
		Subject: &pb.SubjectReference{
			Object: &pb.ObjectReference{
				ObjectType: r.SubjectType,
				ObjectId:   r.SubjectID,
			},
			OptionalRelation: r.SubjectRelation,
		},
		OptionalCaveat: caveat,
	}, nil
}

func (s *SpiceDBEngine) UpsertRelationships(ctx context.Context, rels []Relationship) (string, error) {
	if len(rels) == 0 {
		return s.LatestZedToken(), nil
	}
	updates := make([]*pb.RelationshipUpdate, 0, len(rels))
	for _, r := range rels {
		pr, err := toProtoRelationship(r)
		if err != nil {
			return "", err
		}
		updates = append(updates, &pb.RelationshipUpdate{
			Operation:    pb.RelationshipUpdate_OPERATION_TOUCH,
			Relationship: pr,
		})
	}
	resp, err := s.client.WriteRelationships(ctx, &pb.WriteRelationshipsRequest{
		Updates: updates,
	})
	if err != nil {
		return "", fmt.Errorf("spicedb UpsertRelationships: %w", err)
	}
	return s.recordZed(resp.GetWrittenAt().GetToken()), nil
}

func (s *SpiceDBEngine) DeleteRelationships(ctx context.Context, rels []Relationship) (string, error) {
	if len(rels) == 0 {
		return s.LatestZedToken(), nil
	}
	updates := make([]*pb.RelationshipUpdate, 0, len(rels))
	for _, r := range rels {
		pr, err := toProtoRelationship(r)
		if err != nil {
			return "", err
		}
		updates = append(updates, &pb.RelationshipUpdate{
			Operation:    pb.RelationshipUpdate_OPERATION_DELETE,
			Relationship: pr,
		})
	}
	resp, err := s.client.WriteRelationships(ctx, &pb.WriteRelationshipsRequest{
		Updates: updates,
	})
	if err != nil {
		return "", fmt.Errorf("spicedb DeleteRelationships: %w", err)
	}
	return s.recordZed(resp.GetWrittenAt().GetToken()), nil
}

func (s *SpiceDBEngine) GrantJITElevation(ctx context.Context, tenantID, actorID, verifiedWorkItemID string, expiresAt, maxAllowedAt time.Time) (string, error) {
	return s.UpsertRelationships(ctx, []Relationship{
		{
			ResourceType:        TypeTenantOrg,
			ResourceID:          tenantID,
			Relation:            "jit_operator",
			SubjectType:         TypeUser,
			SubjectID:           actorID,
			CaveatName:          "jit_window_active",
			JITExpiresAt:        expiresAt.UTC(),
			JITMaxAllowedAt:     maxAllowedAt.UTC(),
			JITVerifiedWorkItem: strings.TrimSpace(verifiedWorkItemID),
		},
	})
}

func (s *SpiceDBEngine) RevokeJITElevation(ctx context.Context, tenantID, actorID string) (string, error) {
	resp, err := s.client.DeleteRelationships(ctx, &pb.DeleteRelationshipsRequest{
		RelationshipFilter: &pb.RelationshipFilter{
			ResourceType:       TypeTenantOrg,
			OptionalResourceId: tenantID,
			OptionalRelation:   "jit_operator",
			OptionalSubjectFilter: &pb.SubjectFilter{
				SubjectType:       TypeUser,
				OptionalSubjectId: actorID,
			},
		},
	})
	if err != nil {
		return "", fmt.Errorf("spicedb RevokeJITElevation: %w", err)
	}
	return s.recordZed(resp.GetDeletedAt().GetToken()), nil
}

func (s *SpiceDBEngine) RevokeAllTenantJITElevations(ctx context.Context, tenantID string) (string, error) {
	resp, err := s.client.DeleteRelationships(ctx, &pb.DeleteRelationshipsRequest{
		RelationshipFilter: &pb.RelationshipFilter{
			ResourceType:       TypeTenantOrg,
			OptionalResourceId: tenantID,
			OptionalRelation:   "jit_operator",
		},
	})
	if err != nil {
		return "", fmt.Errorf("spicedb RevokeAllTenantJITElevations: %w", err)
	}
	zed := ""
	if resp.GetDeletedAt() != nil {
		zed = s.recordZed(resp.GetDeletedAt().GetToken())
	}
	return zed, nil
}

func (s *SpiceDBEngine) PurgeTenantRelationships(ctx context.Context, tenantID string) (string, error) {
	var zed string
	resp1, err := s.client.DeleteRelationships(ctx, &pb.DeleteRelationshipsRequest{
		RelationshipFilter: &pb.RelationshipFilter{
			ResourceType:       TypeTenantOrg,
			OptionalResourceId: tenantID,
		},
	})
	if err != nil {
		return "", fmt.Errorf("spicedb PurgeTenantRelationships(resource): %w", err)
	}
	if resp1.GetDeletedAt() != nil {
		zed = s.recordZed(resp1.GetDeletedAt().GetToken())
	}
	for _, childType := range []string{TypeSubUnit, TypeCustomerFacingService, TypeWorkItem, TypeConnectorBinding} {
		resp2, err2 := s.client.DeleteRelationships(ctx, &pb.DeleteRelationshipsRequest{
			RelationshipFilter: &pb.RelationshipFilter{
				ResourceType:     childType,
				OptionalRelation: "tenant",
				OptionalSubjectFilter: &pb.SubjectFilter{
					SubjectType:       TypeTenantOrg,
					OptionalSubjectId: tenantID,
				},
			},
		})
		if err2 != nil {
			return "", fmt.Errorf("spicedb PurgeTenantRelationships(%s): %w", childType, err2)
		}
		if resp2.GetDeletedAt() != nil {
			zed = s.recordZed(resp2.GetDeletedAt().GetToken())
		}
	}
	return zed, nil
}

func (s *SpiceDBEngine) buildConsistency(mode ConsistencyMode, minZedToken string) *pb.Consistency {
	if mode == ConsistencyFullyConsistent {
		return &pb.Consistency{
			Requirement: &pb.Consistency_FullyConsistent{
				FullyConsistent: true,
			},
		}
	}
	tok := strings.TrimSpace(minZedToken)
	if tok == "" {
		tok = s.LatestZedToken()
	}
	if tok != "" {
		return &pb.Consistency{
			Requirement: &pb.Consistency_AtLeastAsFresh{
				AtLeastAsFresh: &pb.ZedToken{Token: tok},
			},
		}
	}
	return &pb.Consistency{
		Requirement: &pb.Consistency_MinimizeLatency{
			MinimizeLatency: true,
		},
	}
}

func caveatNowContext(now time.Time) (*structpb.Struct, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return structpb.NewStruct(map[string]any{
		"now": now.UTC().Format(time.RFC3339Nano),
	})
}

func (s *SpiceDBEngine) CheckPermission(ctx context.Context, req CheckRequest) (bool, string, error) {
	caveatCtx, err := caveatNowContext(req.Now)
	if err != nil {
		return false, "", err
	}
	resp, err := s.client.CheckPermission(ctx, &pb.CheckPermissionRequest{
		Consistency: s.buildConsistency(req.Consistency, req.MinZedToken),
		Resource: &pb.ObjectReference{
			ObjectType: req.ResourceType,
			ObjectId:   req.ResourceID,
		},
		Permission: req.Permission,
		Subject: &pb.SubjectReference{
			Object: &pb.ObjectReference{
				ObjectType: req.SubjectType,
				ObjectId:   req.SubjectID,
			},
		},
		Context: caveatCtx,
	})
	if err != nil {
		return false, "", fmt.Errorf("spicedb CheckPermission(%s:%s#%s@%s:%s): %w",
			req.ResourceType, req.ResourceID, req.Permission, req.SubjectType, req.SubjectID, err)
	}
	zed := ""
	if resp.GetCheckedAt() != nil {
		zed = s.recordZed(resp.GetCheckedAt().GetToken())
	}
	allowed := resp.GetPermissionship() == pb.CheckPermissionResponse_PERMISSIONSHIP_HAS_PERMISSION
	return allowed, zed, nil
}

func (s *SpiceDBEngine) LookupAuthorizedResources(ctx context.Context, resourceType, subjectType, subjectID, permission string, mode ConsistencyMode, minZedToken string, now time.Time) ([]string, string, error) {
	caveatCtx, err := caveatNowContext(now)
	if err != nil {
		return nil, "", err
	}
	stream, err := s.client.LookupResources(ctx, &pb.LookupResourcesRequest{
		Consistency:        s.buildConsistency(mode, minZedToken),
		ResourceObjectType: resourceType,
		Permission:         permission,
		Subject: &pb.SubjectReference{
			Object: &pb.ObjectReference{
				ObjectType: subjectType,
				ObjectId:   subjectID,
			},
		},
		Context: caveatCtx,
	})
	if err != nil {
		return nil, "", fmt.Errorf("spicedb LookupResources(%s#%s): %w", resourceType, permission, err)
	}
	seen := make(map[string]struct{})
	latestZed := ""
	for {
		item, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("spicedb LookupResources stream: %w", err)
		}
		if item.GetLookedUpAt() != nil {
			latestZed = s.recordZed(item.GetLookedUpAt().GetToken())
		}
		// Only include resources with unconditional HAS_PERMISSION (conditional caveats whose
		// condition failed are excluded by SpiceDB when `now` is supplied in Context!).
		if item.GetPermissionship() == pb.LookupPermissionship_LOOKUP_PERMISSIONSHIP_HAS_PERMISSION {
			seen[item.GetResourceObjectId()] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	if latestZed == "" {
		latestZed = s.LatestZedToken()
	}
	return out, latestZed, nil
}

func (s *SpiceDBEngine) LookupAuthorizedTenants(ctx context.Context, subjectType, subjectID, permission string, mode ConsistencyMode, minZedToken string, now time.Time) ([]string, string, error) {
	return s.LookupAuthorizedResources(ctx, TypeTenantOrg, subjectType, subjectID, permission, mode, minZedToken, now)
}

func (s *SpiceDBEngine) PurgeTeamRelationships(ctx context.Context, teamID string) (string, error) {
	if strings.TrimSpace(teamID) == "" {
		return "", nil
	}
	var zed string
	resp1, err := s.client.DeleteRelationships(ctx, &pb.DeleteRelationshipsRequest{
		RelationshipFilter: &pb.RelationshipFilter{
			ResourceType:       TypeTeam,
			OptionalResourceId: teamID,
		},
	})
	if err != nil {
		return "", fmt.Errorf("spicedb PurgeTeamRelationships(resource %s): %w", teamID, err)
	}
	if resp1.GetDeletedAt() != nil {
		zed = s.recordZed(resp1.GetDeletedAt().GetToken())
	}
	for _, resType := range []string{TypeTenantOrg, TypeTeam} {
		resp2, err2 := s.client.DeleteRelationships(ctx, &pb.DeleteRelationshipsRequest{
			RelationshipFilter: &pb.RelationshipFilter{
				ResourceType: resType,
				OptionalSubjectFilter: &pb.SubjectFilter{
					SubjectType:       TypeTeam,
					OptionalSubjectId: teamID,
				},
			},
		})
		if err2 != nil {
			return "", fmt.Errorf("spicedb PurgeTeamRelationships(subject %s on %s): %w", teamID, resType, err2)
		}
		if resp2.GetDeletedAt() != nil {
			zed = s.recordZed(resp2.GetDeletedAt().GetToken())
		}
	}
	return zed, nil
}

func (s *SpiceDBEngine) LookupRelationSubjects(ctx context.Context, resourceType, resourceID, relation, subjectType string) ([]string, error) {
	filter := &pb.RelationshipFilter{
		ResourceType:       resourceType,
		OptionalResourceId: resourceID,
		OptionalRelation:   relation,
	}
	if subjectType != "" {
		filter.OptionalSubjectFilter = &pb.SubjectFilter{
			SubjectType: subjectType,
		}
	}
	mode := ConsistencyAtLeastAsFresh
	if s.LatestZedToken() == "" {
		mode = ConsistencyFullyConsistent
	}
	stream, err := s.client.ReadRelationships(ctx, &pb.ReadRelationshipsRequest{
		Consistency:        s.buildConsistency(mode, ""),
		RelationshipFilter: filter,
	})
	if err != nil {
		return nil, fmt.Errorf("spicedb ReadRelationships(%s:%s#%s): %w", resourceType, resourceID, relation, err)
	}
	seen := make(map[string]struct{})
	for {
		item, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("spicedb ReadRelationships stream: %w", err)
		}
		if item.GetReadAt() != nil {
			s.recordZed(item.GetReadAt().GetToken())
		}
		rel := item.GetRelationship()
		if rel != nil &&
			rel.GetOptionalCaveat() == nil &&
			rel.GetSubject() != nil &&
			rel.GetSubject().GetObject() != nil &&
			rel.GetSubject().GetOptionalRelation() == "" {
			if sid := strings.TrimSpace(rel.GetSubject().GetObject().GetObjectId()); sid != "" {
				seen[sid] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for sid := range seen {
		out = append(out, sid)
	}
	sort.Strings(out)
	return out, nil
}
