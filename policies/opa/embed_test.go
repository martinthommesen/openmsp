package opa

import (
	"testing"

	"github.com/open-policy-agent/opa/v1/tester"
)

// Run the standalone Rego cases as part of go test, including inputs
// that the typed Go client would never construct.
func TestAgentAutonomyRego(t *testing.T) {
	results, err := tester.Run(t.Context(), "agent_autonomy.rego", "agent_autonomy_test.rego")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) == 0 {
		t.Fatal("no Rego cases loaded")
	}
	for _, result := range results {
		if !result.Pass() {
			t.Error(result)
		}
	}
}
