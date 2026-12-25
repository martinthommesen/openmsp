package server

import (
	"sync"
	"testing"

	"connectrpc.com/connect"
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
		st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
		tenant, actor = sess.WriteTenantID, auth.SubjectID
		cp = NewControlPlaneServer(st)
	}
	_, token := bearerOption(t, cp.State, actor, "msp_lead", "")
	return tenantClient{cp: cp, tenant: tenant, token: token}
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
