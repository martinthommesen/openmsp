package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/hub"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/schemas/webhooks"
	"go.yaml.in/yaml/v3"
)

func TestTMFWebhookPublishers(t *testing.T) {
	var component struct {
		Metadata struct{ Name string }
		Spec     struct {
			Notifications struct {
				Topics []struct {
					Hub       string
					Resources []string
				} `yaml:"publishedEvents"`
			} `yaml:"eventNotification"`
		}
	}
	raw, err := os.ReadFile(filepath.Join(v101RepoRoot(t), "deploy", "oda-canvas", "openmsp-oda-component.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, &component); err != nil {
		t.Fatal(err)
	}
	published := make(map[string][]string)
	for _, topic := range component.Spec.Notifications.Topics {
		if len(topic.Resources) == 0 || published[topic.Hub] != nil {
			t.Fatal("invalid or duplicate topic", topic.Hub)
		}
		published[topic.Hub] = topic.Resources
	}
	for _, spec := range canonicalTMFv5Specs {
		if spec.WorkKind != 0 && hub.WorkAPI(spec.WorkKind) != spec.Code {
			t.Errorf("%s: wrong work item mapping", spec.Code)
		}
		route := spec.hubPath("/" + component.Metadata.Name + "/tmf-api")
		want := webhooks.Types(spec.Code)
		if got := published[route]; !slices.Equal(got, want) {
			t.Errorf("ODA %s: got %v want %v", route, got, want)
		}
		delete(published, route)
	}
	if len(published) != 0 {
		t.Errorf("unserved topics %v", published)
	}
}

func TestWebhookRegistrationChecksPublisherAndType(t *testing.T) {
	c := commandClient(t, false)
	c.cp.State.AllowLoopbackWebhooksForTest = true
	ctx := t.Context()
	mux := c.cp.Handler()
	for _, tc := range []struct {
		code, query string
		status      int
	}{
		{"TMF632", "", 404}, {"TMF633", "", 404}, {"TMF669", "", 404},
		{"TMF621", "eventType=" + hub.AlarmUpdated, 400},
		{"TMF621", "contains=prod&contains=test", 400},
		{"TMF621", "eventType=" + hub.WorkItemUpserted + "&contains=billing%26usage", 201},
	} {
		req := &v1.RegisterHubSubscriptionRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), CallbackUrl: "http://127.0.0.1:8888/hooks", TmfApiCode: tc.code, QueryFilter: tc.query}
		_, err := c.cp.RegisterHubSubscription(ctx, v101AuthReq(req, c.token))
		if (tc.status == 201 && err != nil) || (tc.status != 201 && connect.CodeOf(err) != connect.CodeInvalidArgument) {
			t.Errorf("Connect %s filter %q: %v", tc.code, tc.query, err)
		}
		spec := allowedOpenAPISpecs[strings.ToLower(tc.code)]
		body := `{"callback":"` + req.CallbackUrl + `","tenantId":"` + c.tenant + `","query":"` + tc.query + `"}`
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, spec.hubPath("/tmf-api"), strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+c.token)
		request.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, request)
		if w.Code != tc.status {
			t.Errorf("REST %s %q got %d, want %d: %.140s", tc.code, tc.query, w.Code, tc.status, w.Body.String())
		}
	}
}
