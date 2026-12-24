package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestSCIMDirectoryErasure(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := knowledgeClient(t, pg)
			ctx := t.Context()
			token, err := c.cp.CreateScimToken(ctx, v101AuthReq(&v1.CreateScimTokenRequest{IdempotencyKey: id.NewV7(), TenantId: c.tenant, Description: "Tenant directory"}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			c.cp.mountSCIMv2Endpoints(mux)
			do := func(method, path, body string, status int) map[string]any {
				t.Helper()
				r := httptest.NewRequestWithContext(ctx, method, "/scim/v2"+path, strings.NewReader(body))
				r.Header.Set("Authorization", "Bearer "+token.Msg.PlaintextBearerToken)
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, r)
				if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("%s %s: expected %d, got %d: %s", method, path, status, w.Code, w.Body.String())
				}
				var payload map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
					t.Fatal(err)
				}
				return payload
			}
			const user = `{"externalId":"employee-1","userName":"user@example.test","displayName":"Original user","active":true}`
			pid := do("POST", "/Users", user, 201)["id"].(string)
			do("POST", "/Users", strings.Replace(user, "Original user", "Duplicate", 1), 409)
			if res := do("GET", "/Users/"+pid, "", 200); res["displayName"] != "Original user" {
				t.Fatalf("duplicate user changed the profile: %v", res)
			}
			group := `{"externalId":"group-one","displayName":"Reviewers","members":[{"value":"` + pid + `"}]}`
			teamID := do("POST", "/Groups", group, 201)["id"].(string)
			do("POST", "/Groups", strings.Replace(group, "Reviewers", "Duplicate", 1), 409)
			teams, err := c.cp.ListTeams(ctx, v101AuthReq(&v1.ListTeamsRequest{TenantId: c.tenant}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			var teamName string
			for _, team := range teams.Msg.Teams {
				if team.Id == teamID {
					teamName = team.DisplayName
				}
			}
			if teamName != "Reviewers" {
				t.Fatalf("duplicate changed team to %q", teamName)
			}
			lookup := func() *v1.ResolvedSubject {
				t.Helper()
				res, e := c.cp.BatchResolveSubjects(ctx, v101AuthReq(&v1.BatchResolveSubjectsRequest{TenantId: c.tenant, SubjectPseudonymIds: []string{pid}}, c.token))
				if e != nil || len(res.Msg.Subjects) != 1 {
					t.Fatalf("lookup: %v %v", res, e)
				}
				return res.Msg.Subjects[0]
			}
			if profile := lookup(); profile.ProfileVersion != 1 || profile.Email != "user@example.test" {
				t.Fatalf("registration mismatch: %v", profile)
			}
			do("PATCH", "/Users/"+pid, `{"Operations":[{"op":"replace","path":"displayName","value":"Reviewed"}]}`, 200)
			req := &v1.EraseSubjectPiiRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), GdprRequestReference: "E-182", SubjectPseudonymId: pid, ExpectedProfileVersion: 1}
			if _, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(req, c.token)); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("stale erasure: %v", err)
			}
			if profile := lookup(); profile.ProfileVersion != 2 || profile.DisplayName != "Reviewed" {
				t.Fatalf("profile: %v", profile)
			}
			if members := do("GET", "/Groups/"+teamID, "", 200)["members"].([]any); len(members) != 1 {
				t.Fatal(members)
			}
			req.ExpectedProfileVersion = 2
			req.IdempotencyKey = id.NewV7()
			erased, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(req, c.token))
			if err != nil || !erased.Msg.DekShredded {
				t.Fatalf("erase: %v %v", erased, err)
			}
			if !lookup().IsShredded {
				t.Fatal("profile still active")
			}
			do("GET", "/Users/"+pid, "", 404)
			if res := do("GET", "/Users", "", 200); res["totalResults"] != float64(0) {
				t.Fatal(res)
			}
			if members := do("GET", "/Groups/"+teamID, "", 200)["members"].([]any); len(members) != 0 {
				t.Fatal(members)
			}
			do("POST", "/Users", user, 409)
		})
	}
}
