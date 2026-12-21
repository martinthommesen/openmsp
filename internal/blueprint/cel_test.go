package blueprint

import "testing"

func TestBlueprintCELTransitionGuardAndRouting(t *testing.T) {
	ev, err := NewEvaluator()
	if err != nil {
		t.Fatal(err)
	}

	// Transition guard requiring root_cause field before resolving a production critical ticket
	guard := `!(to_state == "resolved" && environment == "production" && severity == "critical") || ("root_cause" in fields && size(string(fields["root_cause"])) > 5)`

	ok, err := ev.EvalGuard(guard, EvalContext{
		Severity:    "critical",
		ToState:     "resolved",
		Environment: "production",
		Fields:      map[string]any{},
	})
	if err != nil || ok {
		t.Fatalf("expected CEL guard to reject missing root_cause, got ok=%v err=%v", ok, err)
	}

	ok, err = ev.EvalGuard(guard, EvalContext{
		Severity:    "critical",
		ToState:     "resolved",
		Environment: "production",
		Fields:      map[string]any{"root_cause": "ArgoCD sync #a81f2c reverted"},
	})
	if err != nil || !ok {
		t.Fatalf("expected CEL guard to pass with root_cause, got ok=%v err=%v", ok, err)
	}

	team, err := ev.EvalTeamRoute(`environment == "production" ? "sre-prod-pod" : "platform-support"`, EvalContext{
		Environment: "production",
	})
	if err != nil || team != "sre-prod-pod" {
		t.Fatalf("expected sre-prod-pod route, got team=%q err=%v", team, err)
	}
}
