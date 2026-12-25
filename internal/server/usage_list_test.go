package server

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
)

func (c tenantClient) statement(t *testing.T, month string) *v1.TenantUsageStatement {
	t.Helper()
	res, err := c.cp.GenerateTenantUsageStatement(t.Context(), v101AuthReq(&v1.GenerateTenantUsageStatementRequest{
		TenantId: c.tenant, IdempotencyKey: id.NewV7(), BillingPeriod: month, AllowNewRevision: true,
	}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.Statement
}

func TestUsageHistoryCursor(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		list := func(page *v1.PageRequest, want connect.Code) *v1.ListTenantUsageStatementsResponse {
			t.Helper()
			res, err := c.cp.ListTenantUsageStatements(t.Context(), v101AuthReq(&v1.ListTenantUsageStatementsRequest{TenantId: c.tenant, Page: page}, c.token))
			if want != 0 {
				if connect.CodeOf(err) != want {
					t.Fatalf("list %+v: want %v, got %v", page, want, err)
				}
				return nil
			}
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg
		}
		feb := c.statement(t, "2026-02")
		march := c.statement(t, "2026-03")
		latest := c.statement(t, "2026-03")
		first := list(&v1.PageRequest{PageSize: 1, IncludeTotalCount: true}, 0)
		if len(first.Statements) != 1 || first.Statements[0].Id != latest.Id || first.Page.GetTotalCount() != 3 || first.Page.GetNextPageToken() == "" {
			t.Fatalf("first page %+v", first)
		}
		token := first.Page.NextPageToken
		c.statement(t, "2026-04")
		c.statement(t, "2026-03")
		second := list(&v1.PageRequest{PageSize: 2, PageToken: token}, 0)
		if len(second.Statements) != 2 || second.Statements[0].Id != march.Id || second.Statements[1].Id != feb.Id || second.Page.NextPageToken != "" || second.Page.TotalCount != 0 {
			t.Fatalf("expected only remaining March and February statements, got %v", second)
		}
		last := list(&v1.PageRequest{PageToken: token, IncludeTotalCount: true}, 0)
		if last.Page.TotalCount != 5 || len(last.Statements) != 2 {
			t.Fatalf("count must include all revisions, got %v", last)
		}
		one := list(&v1.PageRequest{PageSize: 1, Offset: 2}, 0)
		if len(one.Statements) != 1 || one.Statements[0].Id != latest.Id || one.Page.NextPageToken != token {
			t.Fatal("offset page did not seek from its last statement")
		}
		if tail := list(&v1.PageRequest{PageSize: 500, Offset: 2147483647, IncludeTotalCount: true}, 0); len(tail.Statements) != 0 || tail.Page.TotalCount != 5 {
			t.Fatalf("bad end page: %v", tail)
		}
		for _, bad := range []string{id.NewV7() + "|2026-02|1", c.tenant + "|2026-02|0", c.tenant + "|2026-13|1", c.tenant + "|2026-03|9223372036854775808", "1"} {
			list(&v1.PageRequest{PageToken: base64.RawURLEncoding.EncodeToString([]byte(bad))}, connect.CodeInvalidArgument)
		}
		list(&v1.PageRequest{Offset: -1}, connect.CodeInvalidArgument)
		list(&v1.PageRequest{PageSize: -1}, connect.CodeInvalidArgument)
		list(&v1.PageRequest{Offset: 1, PageToken: token}, connect.CodeInvalidArgument)
	})
}

func TestTMFUsageAuditorScope(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		mux := http.NewServeMux()
		c.cp.mountTMFv5ExtendedAPIs(mux, "/tmf-api")
		const base = "/tmf-api/usageManagement/v5/usage"
		get := func(token, path string, status int) *httptest.ResponseRecorder {
			t.Helper()
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != status {
				t.Fatalf("GET %s got %d, want %d: %.240s", path, w.Code, status, w.Body.String())
			}
			return w
		}
		tenant, ok, err := c.cp.State.LookupTenantInternal(ctx, c.tenant)
		if err != nil || !ok || tenant.Slug == "" {
			t.Fatalf("tenant: %v, %v", tenant, err)
		}
		subject := id.NewV7()
		_, auditor := bearerOption(t, c.cp.State, subject, "compliance_auditor", "")
		older := c.statement(t, "2026-01")
		newer := c.statement(t, "2026-01")
		page := get(auditor, base+"?tenantId="+c.tenant+"&fields=status&status=RATED&offset=1&limit=1", 206)
		var entries []map[string]any
		if err := json.Unmarshal(page.Body.Bytes(), &entries); err != nil || len(entries) != 1 || page.Header().Get("X-Total-Count") != "2" || entries[0]["id"] != older.Id || entries[0]["usageCharacteristic"] != nil || entries[0]["status"] != "rated" {
			t.Errorf("projected page %v: %s %v", page.Header(), page.Body.String(), err)
		}
		if all := get(auditor, base+"?limit=1", 206); all.Header().Get("X-Result-Count") != "1" {
			t.Fatal("expected a provider usage statement")
		}
		detail := get(auditor, base+"/"+newer.Id, 200)
		if detail.Header().Get("X-OpenMSP-Statement-JCS-SHA256") != newer.JcsStatementSha256 || detail.Header().Get("X-OpenMSP-Transit-HMAC") != newer.OpenbaoTransitHmac {
			t.Fatal("missing verified statement headers")
		}
		get(auditor, base+"/"+strings.ToUpper(newer.Id)+"?tenantId="+tenant.Slug, 200)
		get(c.token, base+"/"+newer.Id+"?tenantId="+tenant.Slug, 200)
		if empty := get(auditor, base+"?status=pending", 200); empty.Header().Get("X-Total-Count") != "0" {
			t.Fatal("incorrect status filter")
		}
		csvRes := get(auditor, base+"?tenantId="+tenant.Slug+"&format=csv&limit=1", 200)
		rows, err := csv.NewReader(csvRes.Body).ReadAll()
		if err != nil || len(rows) != 3 || !strings.Contains(strings.Join(rows[1], ","), newer.Id) {
			t.Fatalf("expected complete ordered CSV: %v %v", rows, err)
		}
		get(auditor, base+"/"+id.NewV7(), 404)
		get(auditor, base+"?tenantId=", 400)
		_, requester := c.clientIdentity(t, "client_requester", "client_requester")
		get(requester, base, 403)
		get(requester, base+"/"+newer.Id, 403)

		// Only a live audit grant should expose the tenant through unscoped links.
		state := c.cp.State
		state.Drivers.Authz = drivers.AuthzSpiceDB
		provider, _ := state.ProviderIDs()
		relations := []authz.Relationship{
			{ResourceType: authz.TypeProviderOrg, ResourceID: provider, Relation: "compliance_auditor", SubjectType: authz.TypeUser, SubjectID: subject},
			{ResourceType: authz.TypeTenantOrg, ResourceID: c.tenant, Relation: "provider", SubjectType: authz.TypeProviderOrg, SubjectID: provider},
		}
		if _, err := state.Authz.WriteRelationships(ctx, authz.Changes{Touch: relations}); err != nil {
			t.Fatal(err)
		}
		get(auditor, base+"/"+older.Id, 200)
		if _, err := state.Authz.WriteRelationships(ctx, authz.Changes{Delete: relations[:1]}); err != nil {
			t.Fatal(err)
		}
		get(auditor, base+"/"+older.Id, 404)
		get(auditor, base+"/"+older.Id+"?tenantId="+c.tenant, 403)
		if after := get(auditor, base, 200); after.Header().Get("X-Total-Count") != "0" {
			t.Fatal("revoked tenant remains in the usage list")
		}
	})
}
