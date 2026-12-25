package server

import (
	"github.com/martinthommesen/openmsp/internal/id"
	"testing"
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
