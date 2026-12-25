package blueprint

import (
	"encoding/json"
	"os"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

func TestBlueprintFormContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/layout.json")
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Schema json.RawMessage
		Cases  []struct {
			Name           string
			Schema, Layout json.RawMessage
			Valid          bool
		}
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}
	for _, tc := range suite.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			schema := tc.Schema
			if schema == nil {
				schema = suite.Schema
			}
			_, err := ComputeBlueprintProtoManifestSHA256(&v1.Blueprint{JsonSchema: string(schema), UiFormLayoutJson: string(tc.Layout)})
			if (err == nil) != tc.Valid {
				t.Fatalf("valid = %v, manifest error = %v", tc.Valid, err)
			}
		})
	}
}
