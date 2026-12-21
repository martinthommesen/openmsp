package audit

import (
	"encoding/json"
	"testing"
)

func TestLedgerChainAndTamperDetection(t *testing.T) {
	ledger := NewLedger([]byte("test-openbao-transit-hmac-secret"))

	e1, err := ledger.Append(AppendInput{
		TenantID:         "tenant-acme",
		ActorPseudonymID: "00000000-0000-0000-0000-000000000001",
		ActorKind:        "human",
		Action:           "work_item.create|with|pipes",
		TargetURI:        "sid:work_item:INC-1",
		SpiceDBZedToken:  "zed-1",
		TraceID:          "trace-abc",
		ForensicPayload:  map[string]any{"z_key": 2, "a_key": "first"},
	})
	if err != nil {
		t.Fatalf("append e1: %v", err)
	}
	if e1.PrevHash != GenesisPrevHash {
		t.Fatalf("expected genesis prev hash, got %s", e1.PrevHash)
	}

	if e1.TenantKEKForensicEnvelope != `{"a_key":"first","z_key":2}` {
		t.Fatalf("unexpected JCS envelope: %s", e1.TenantKEKForensicEnvelope)
	}

	e2, err := ledger.Append(AppendInput{
		TenantID:         "tenant-acme",
		ActorPseudonymID: "00000000-0000-0000-0000-000000000002",
		ActorKind:        "ai_agent",
		Action:           "argocd.rollbackToRevision",
		TargetURI:        "sid:resource:k8s:prod:payments",
		OPADecisionID:    "opa-99",
		TraceID:          "trace-def",
		ForensicPayload:  map[string]any{"revision": "v1.4.1"},
	})
	if err != nil {
		t.Fatalf("append e2: %v", err)
	}
	if e2.PrevHash != e1.EntryHash {
		t.Fatalf("broken hash link: %s != %s", e2.PrevHash, e1.EntryHash)
	}

	intact, hmacOK, count, badSeq := ledger.VerifyChain("tenant-acme")
	if !intact || !hmacOK || count != 2 || badSeq != 0 {
		t.Fatalf("expected intact chain of 2, got intact=%v hmac=%v count=%d badSeq=%d", intact, hmacOK, count, badSeq)
	}

	ledger.chains["tenant-acme"][0].TenantKEKForensicEnvelope = `{"a_key":"tampered","z_key":2}`
	intact, _, _, badSeq = ledger.VerifyChain("tenant-acme")
	if intact || badSeq != 1 {
		t.Fatalf("expected tamper detection at seq 1, got intact=%v badSeq=%d", intact, badSeq)
	}
}

func TestLengthPrefixEliminatesDelimiterCollision(t *testing.T) {
	a := Entry{TenantID: "t1", Action: "foo|bar", TargetURI: "baz"}
	b := Entry{TenantID: "t1", Action: "foo", TargetURI: "bar|baz"}
	if ComputeEntryHash(a) == ComputeEntryHash(b) {
		t.Fatal("length-prefixed framing collided across shifted pipe delimiter")
	}
}

func TestRFC8785JCSNumbersUnescapedHTMLAndUTF16Sorting(t *testing.T) {
	// 1. Semantically identical numbers ("1", "1.00", "1e0", "-0.0" vs "0") must produce identical JCS hashes!
	rawA := json.RawMessage(`{"zero":-0.0,"hundred":1e2,"one":1.00,"small":0.000001,"tiny":1e-7,"huge":1e21,"promql":"rate(err[5m]) > 0.02 && a < b"}`)
	rawB := json.RawMessage(`{"promql":"rate(err[5m]) > 0.02 && a < b","huge":1e+21,"tiny":0.0000001,"small":1e-6,"one":1,"hundred":100.0,"zero":0}`)

	bytesA, shaA, err := CanonicalizeJCS(rawA)
	if err != nil {
		t.Fatalf("CanonicalizeJCS rawA: %v", err)
	}
	bytesB, shaB, err := CanonicalizeJCS(rawB)
	if err != nil {
		t.Fatalf("CanonicalizeJCS rawB: %v", err)
	}
	if shaA != shaB || string(bytesA) != string(bytesB) {
		t.Fatalf("RFC 8785 mismatch:\n  A=%s\n  B=%s", string(bytesA), string(bytesB))
	}
	expected := `{"huge":1e+21,"hundred":100,"one":1,"promql":"rate(err[5m]) > 0.02 && a < b","small":0.000001,"tiny":1e-7,"zero":0}`
	if string(bytesA) != expected {
		t.Fatalf("expected JCS:\n  %s\ngot:\n  %s", expected, string(bytesA))
	}

	// 2. RFC 8785 §3.2.3 UTF-16 key ordering vs UTF-8 ordering:
	// U+1F600 (surrogate pair 0xD83D 0xDE00) sorts BEFORE U+E000 (0xE000) in UTF-16,
	// whereas in UTF-8 U+E000 (0xEE 0x80 0x80) sorts BEFORE U+1F600 (0xF0 0x9F 0x98 0x80)!
	utf16Test := json.RawMessage("{\"\uE000\":1,\"\U0001F600\":2}")
	jcsUTF16, _, err := CanonicalizeJCS(utf16Test)
	if err != nil {
		t.Fatalf("CanonicalizeJCS UTF-16: %v", err)
	}
	expectedUTF16 := "{\"\U0001F600\":2,\"\uE000\":1}"
	if string(jcsUTF16) != expectedUTF16 {
		t.Fatalf("expected UTF-16 code unit ordering %q, got %q", expectedUTF16, string(jcsUTF16))
	}
}
