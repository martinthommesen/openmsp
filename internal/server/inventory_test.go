package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestInventoryLinksRetainTenantAndLiteralURI(t *testing.T) {
	st, _, srv, token, _ := v101StartMemServer(t)
	exerciseInventory(t, st, srv.Config.Handler, token, id.DemoTenantFjordBankID, id.DemoTenantOsloLogisticsID)
}

func TestPostgresInventoryLinksRetainTenantAndLiteralURI(t *testing.T) {
	st, sess, actor := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
	_, token := bearerOption(t, st, actor.SubjectID, actor.Role, "")
	_, root := st.ProviderIDs()
	exerciseInventory(t, st, NewControlPlaneServer(st).Handler(), token, sess.WriteTenantID, root)
}

func exerciseInventory(t *testing.T, st *State, handler http.Handler, token, first, second string) {
	t.Helper()
	read := func(path string, code int, dst any) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatalf("GET %s got %d, want %d: %s", path, w.Code, code, w.Body)
		}
		if dst != nil {
			if err := json.NewDecoder(w.Body).Decode(dst); err != nil {
				t.Fatal(err)
			}
		}
	}
	for layer, base := range map[string]string{
		"resource":                "/tmf-api/resourceInventory/v5/resource",
		"customer_facing_service": "/tmf-api/serviceInventory/v5/service",
	} {
		sid := "sid:" + layer + ":branch/office%2Fdevice"
		alias := sid + ":alias"
		pair := map[string]string{first: "Office A", second: "Office B"}
		for tenant, name := range pair {
			assertion := graph.Assertion{TenantID: tenant, Kind: "node_upsert", SubjectLayer: layer, SubjectURI: sid, SourceConnector: "inventory", Attributes: map[string]any{"display_name": name}}
			if st.PGStore != nil {
				provider, _ := st.ProviderIDs()
				sess := sessionFromAuthMap(CallerPrincipal{SubjectID: id.NewV7(), Role: "msp_lead"}, map[string]bool{tenant: true}, provider, tenant)
				if err := st.PGStore.UpsertGraphAssertion(t.Context(), sess, assertion); err != nil {
					t.Fatal(err)
				}
				if _, err := st.PGStore.UpsertEntityAliases(t.Context(), sess, tenant, []*v1.EntityAlias{{AliasUri: alias, CanonicalSidUri: sid, SourceConnector: "inventory"}}); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := st.Graph.ApplyAssertion(assertion); err != nil {
					t.Fatal(err)
				}
				st.Graph.UpsertAlias(tenant, alias, sid)
			}
		}
		type record struct{ ID, Href, Name string }
		var rows []record
		read(base, http.StatusOK, &rows)
		matched := 0
		for _, r := range rows {
			if r.ID != sid {
				continue
			}
			link, err := url.Parse(r.Href)
			if err != nil {
				t.Fatal(err)
			}
			if pair[link.Query().Get("tenantId")] != r.Name {
				t.Fatalf("unscoped or misdirected response %v", r)
			}
			var detail record
			read(r.Href, http.StatusOK, &detail)
			if detail != r {
				t.Errorf("followed %v, got %v", r, detail)
			}
			matched++
		}
		if matched != 2 {
			t.Fatalf("expected both services, got %v", rows)
		}
		path := base + "/" + url.PathEscape(sid)
		read(path, http.StatusConflict, nil)
		read(path+"?tenantId="+id.NewV7(), http.StatusNotFound, nil)
		read(path+"?tenantId="+first+"&tenantId="+second, http.StatusBadRequest, nil)
		var byAlias record
		read(base+"/"+url.PathEscape(alias)+"?tenantId="+first, http.StatusOK, &byAlias)
		if byAlias.ID != sid || byAlias.Name != pair[first] {
			t.Fatalf("alias resolved outside tenant: %v", byAlias)
		}
	}
}
