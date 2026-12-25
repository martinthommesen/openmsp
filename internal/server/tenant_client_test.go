package server

import (
	"sync"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

type tenantClient struct {
	cp     *ControlPlaneServer
	tenant string
	token  string
}

func commandClient(t *testing.T, pg bool) tenantClient {
	t.Helper()
	mem, cp, _, _, _ := v101StartMemServer(t)
	tenant := id.DemoTenantOsloLogisticsID
	actor := id.DemoActorAstridID
	if pg {
		st, sess, auth := postgresCommandState(t)
		st.Config, st.TokenAuth, st.CEL = mem.Config, mem.TokenAuth, mem.CEL
		tenant, actor = sess.WriteTenantID, auth.SubjectID
		cp = NewControlPlaneServer(st)
	}
	_, token := bearerOption(t, cp.State, actor, "msp_lead", "")
	return tenantClient{cp: cp, tenant: tenant, token: token}
}

func (c tenantClient) clientIdentity(t *testing.T, role, relation string) (string, string) {
	t.Helper()
	key := id.NewV7()
	user := c.scim(t).do("POST", "/Users", `{"userName":"`+key+`@tenant.example","externalId":"`+key+`"}`, 201)["id"].(string)
	if _, err := c.cp.UpsertPartyRole(t.Context(), v101AuthReq(&v1.UpsertPartyRoleRequest{
		TenantId: c.tenant, IdempotencyKey: id.NewV7(), RoleName: "Support", EngagedSubjectId: user, SpicedbRelation: relation,
	}, c.token)); err != nil {
		t.Fatal(err)
	}
	_, jwt := bearerOption(t, c.cp.State, user, role, c.tenant)
	return user, jwt
}

// singleCommit releases competing writers together, waits for every response
// and requires every losing request to report the expected conflict.
func singleCommit[T any](t *testing.T, writers int, conflict connect.Code, send func(int) (*connect.Response[T], error)) *T {
	t.Helper()
	var ready, done sync.WaitGroup
	ready.Add(writers)
	replies := make([]*connect.Response[T], writers)
	errs := make([]error, writers)
	for i := range writers {
		done.Go(func() {
			ready.Done()
			ready.Wait()
			replies[i], errs[i] = send(i)
		})
	}
	done.Wait()
	var winner *T
	for i, err := range errs {
		if err != nil && connect.CodeOf(err) == conflict {
			continue
		}
		if err != nil || winner != nil || replies[i] == nil || replies[i].Msg == nil {
			t.Fatalf("expected one commit and %d %v conflicts, got %v", writers-1, conflict, errs)
		}
		winner = replies[i].Msg
	}
	if winner == nil {
		t.Fatalf("no writer committed: %v", errs)
	}
	return winner
}

func forEachCommandStore(t *testing.T, run func(*testing.T, tenantClient)) {
	t.Helper()
	for _, name := range []string{"memory", "postgres"} {
		t.Run(name, func(t *testing.T) { run(t, commandClient(t, name == "postgres")) })
	}
}

func (c tenantClient) ticket(t *testing.T, title string, vis v1.VisibilityTier) *v1.WorkItem {
	t.Helper()
	res, err := c.cp.CreateWorkItem(t.Context(), v101AuthReq(&v1.CreateWorkItemRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: title, Visibility: vis, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, Priority: 3}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.WorkItem
}
