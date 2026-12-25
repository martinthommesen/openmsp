package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

func partialBroadcast(t *testing.T, err error) string {
	t.Helper()
	var response *connect.Error
	if !errors.As(err, &response) || response.Code() != connect.CodeAborted || len(response.Details()) != 1 {
		t.Fatalf("missing partial results: %v", err)
	}
	raw, err := response.Details()[0].Value()
	result, ok := raw.(*v1.BroadcastSwarmUpdateResponse)
	if err != nil || !ok || len(result.Outcomes) != 3 || result.UpdatedChildTicketCount != 2 || result.OperationId == "" {
		t.Fatalf("partial results: %v %v", raw, err)
	}
	for i, child := range result.Outcomes {
		if i == 1 {
			if child.Status != v1.SwarmChildStatus_SWARM_CHILD_STATUS_FAILED || child.ErrorCode == "" {
				t.Fatalf("missing child failure: %v", child)
			}
		} else if child.Status != v1.SwarmChildStatus_SWARM_CHILD_STATUS_UPDATED {
			t.Fatalf("missing child receipt: %v", child)
		}
	}
	return result.OperationId
}

func TestSwarmRetryUsesOriginalChildren(t *testing.T) {
	s, _, server, token, _ := v101StartMemServer(t)
	client := openmspv1connect.NewOperationsServiceClient(server.Client(), server.URL)
	ctx := t.Context()
	tenant := id.DemoTenantFjordBankID
	create := func(title string) string {
		t.Helper()
		res, err := client.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{TenantId: tenant, Title: title, Priority: 3, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET}, token))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg.WorkItem.Id
	}
	master := create("Checkout")
	attach := func(child string, enabled bool) {
		t.Helper()
		_, err := client.AttachToMajorIncidentSwarm(ctx, v101AuthReq(&v1.AttachToMajorIncidentSwarmRequest{IdempotencyKey: "attach/" + child, MasterTenantId: tenant, MasterWorkItemId: master, ChildTenantId: tenant, ChildWorkItemId: child, PropagateSanitizedUpdates: enabled}, token))
		if err != nil {
			t.Fatal(err)
		}
	}
	kids := []string{create("First"), create("Second"), create("Third")}
	for _, ticket := range kids {
		attach(ticket, true)
	}
	attach(kids[0], true)
	broadcast := &v1.BroadcastSwarmUpdateRequest{IdempotencyKey: "outage-notice", MasterTenantId: tenant, MasterWorkItemId: master, SanitizedPublicMessageMd: "We are investigating."}
	s.mu.Lock()
	missing := s.workItems[kids[1]]
	delete(s.workItems, kids[1])
	s.mu.Unlock()
	_, err := client.BroadcastSwarmUpdate(ctx, v101AuthReq(broadcast, token))
	op := partialBroadcast(t, err)
	s.mu.Lock()
	s.workItems[missing.Id] = missing
	s.mu.Unlock()
	late := create("Later")
	attach(late, true)
	for range 2 {
		result, err := client.BroadcastSwarmUpdate(ctx, v101AuthReq(broadcast, token))
		if err != nil || result.Msg.OperationId != op || result.Msg.UpdatedChildTicketCount != 3 || result.Msg.AuditSeal == nil {
			t.Fatalf("retry: %v %v", result, err)
		}
	}
	broadcast.SanitizedPublicMessageMd = "Changed"
	if _, err := client.BroadcastSwarmUpdate(ctx, v101AuthReq(broadcast, token)); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("key reused for different content: %v", err)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ticket := range append(kids, late) {
		count := 0
		for _, e := range s.timelines[ticket] {
			if e.EntryType == "SWARM_BROADCAST" {
				count++
			}
		}
		if ticket == late && count != 0 || ticket != late && count != 1 {
			t.Fatalf("ticket %s received %d broadcasts", ticket, count)
		}
	}
}

type interruptSecondChild struct {
	authz.Engine
	calls int
}

func (a *interruptSecondChild) CheckPermission(context.Context, authz.CheckRequest) (bool, string, error) {
	a.calls++
	if a.calls == 2 {
		return false, "", errors.New("temporary permission lookup failure")
	}
	return true, "", nil
}

func TestPostgresSwarmResumesAcrossInstances(t *testing.T) {
	s, sess, caller := postgresCommandState(t)
	tenant := sess.WriteTenantID
	ctx := t.Context()
	create := func(title string) *v1.WorkItem {
		t.Helper()
		wi, _, err := s.PGStore.CreateWorkItemAtomic(ctx, sess, postgres.CreateWorkItemAtomicInput{WorkItem: &v1.WorkItem{
			TenantId: tenant, Title: title, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, LifecycleState: "OPEN",
			Visibility: v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER, Severity: v1.SeverityLevel_SEVERITY_LEVEL_MAJOR, Priority: 3, RequesterPseudonymId: caller.SubjectID, Version: 1,
		}})
		if err != nil {
			t.Fatal(err)
		}
		return wi
	}
	master := create("Master")
	var kids []*v1.WorkItem
	for i := range 3 {
		child := create(fmt.Sprintf("Report %d", i))
		kids = append(kids, child)
		if err := s.PGStore.AttachToIncidentSwarm(ctx, sess, postgres.SwarmTickets{MasterTenantID: tenant, MasterID: master.Id, ChildTenantID: tenant, ChildID: child.Id}, "", id.NewV7(), true); err != nil {
			t.Fatal(err)
		}
	}
	s.Drivers.Authz = drivers.AuthzSpiceDB
	s.Authz = &interruptSecondChild{Engine: s.Authz}
	req := &v1.BroadcastSwarmUpdateRequest{IdempotencyKey: "notice", MasterTenantId: tenant, MasterWorkItemId: master.Id, SanitizedPublicMessageMd: "Repair underway"}
	_, err := NewControlPlaneServer(s).broadcastSwarm(ctx, caller, sess, master, req)
	op := partialBroadcast(t, err)
	db, err := postgres.NewStore(ctx, os.Getenv("OPENMSP_TEST_PG_APP_DSN"), s.KMS)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	other := &State{PGStore: db, KMS: s.KMS, Authz: authz.NewEmbeddedEngine()}
	other.setProviderIDs(&v1.Provider{Id: sess.ProviderID, RootInfraTenantId: sess.AuthorizedTenantIDs[1]})
	cp := NewControlPlaneServer(other)
	var receipt *v1.BroadcastSwarmUpdateResponse
	for range 2 {
		result, err := cp.broadcastSwarm(ctx, caller, sess, master, req)
		if err != nil || result.Msg.OperationId != op || result.Msg.UpdatedChildTicketCount != 3 || result.Msg.AuditSeal == nil {
			t.Fatalf("retry: %v %v", result, err)
		}
		if receipt != nil && !proto.Equal(receipt, result.Msg) {
			t.Fatal("receipt changed on replay")
		}
		receipt = result.Msg
	}
	req.IdempotencyKey = "close"
	req.ResolveAllChildren = true
	req.SanitizedPublicMessageMd = "Issue resolved"
	if _, err := cp.broadcastSwarm(ctx, caller, sess, master, req); err != nil {
		t.Fatal(err)
	}
	for _, child := range kids {
		entries, _, err := db.ListTimelineEntries(ctx, sess, tenant, child.Id, allowedSQLVisibilities(caller), postgres.EventWindow{})
		if err != nil || len(entries) != 2 {
			t.Fatalf("comments on %s: %v %v", child.Id, entries, err)
		}
		var notices, resolutions int
		for _, e := range entries {
			if e.BodyTokenizedMd == "Repair underway" {
				notices++
			}
			if e.FromLifecycleState == "OPEN" && e.ToLifecycleState == "RESOLVED" && e.StatusChangeReason != "" {
				resolutions++
			}
		}
		if notices != 1 || resolutions != 1 {
			t.Fatalf("lost or duplicate timeline data: %v", entries)
		}
	}
}
