package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestTMFDiscoveryFormatsMatch(t *testing.T) {
	const base = "/custom-rest"
	mux := http.NewServeMux()
	mountTMFDiscovery(mux, base)
	read := func(name string) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/openapi/tmf/"+name, nil))
		if w.Code != 200 {
			t.Fatalf("GET %s: %d", name, w.Code)
		}
		return w.Body.Bytes()
	}
	for _, spec := range canonicalTMFv5Specs {
		t.Run(spec.Code, func(t *testing.T) {
			var asYAML, asJSON map[string]any
			if err := yaml.Unmarshal(read(spec.Code+"-v5.0.0.oas.yaml"), &asYAML); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(read(spec.Code+".json"), &asJSON); err != nil {
				t.Fatal(err)
			}
			left, err := json.Marshal(asYAML)
			if err != nil {
				t.Fatal(err)
			}
			right, err := json.Marshal(asJSON)
			if err != nil || !bytes.Equal(left, right) {
				t.Fatalf("YAML and JSON differ: %s / %s", left, right)
			}
			paths := asJSON["paths"].(map[string]any)
			_, registers := paths[spec.hubPath(base)]
			want := spec.Code != "TMF632" && spec.Code != "TMF633" && spec.Code != "TMF669"
			if registers != want || paths[base+spec.ListPath] == nil || paths[base+spec.ListPath+"/{id}"] == nil || paths[spec.hubPath(base)+"/{id}"] == nil {
				t.Fatalf("missing routes for %s", spec.Code)
			}
			if spec.WorkKind != 0 {
				endpoint := paths[base+spec.ListPath+"/{id}"].(map[string]any)
				params := endpoint["parameters"].([]any)
				if len(params) != 2 || params[1].(map[string]any)["name"] != "tenantId" {
					t.Fatalf("missing work item tenant parameter: %v", params)
				}
				if spec.SupportsPatch {
					content := endpoint["patch"].(map[string]any)["requestBody"].(map[string]any)["content"].(map[string]any)
					if content["application/json-patch+json"] == nil || content["application/merge-patch+json"] == nil {
						t.Error("missing supported PATCH media types")
					}
				}
			}
		})
	}
}
