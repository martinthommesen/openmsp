package metering

import (
	"math"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestStatementWindow(t *testing.T) {
	for _, bad := range []string{"", "2026-03-01", "2026-1", "2026-13", "0000-01", "9999-12"} {
		if _, _, err := BillingWindow(bad); err == nil {
			t.Errorf("invalid billing period %q was accepted", bad)
		}
	}
	start, end, err := BillingWindow("2024-02")
	if err != nil || end.Sub(start) != 29*24*time.Hour {
		t.Fatalf("invalid leap month %v %v %v", start, end, err)
	}
	s := NewStatement("tenant", "provider", "2024-02", start, end)
	s.Id = "statement"
	s.GeneratedAt = timestamppb.New(end)
	s.StatementRevision = 1
	s.LlmPromptTokensTotal = 1 << 53
	digest, err := Digest(s)
	if err != nil {
		t.Fatal(err)
	}
	s.JcsStatementSha256 = digest
	s.OpenbaoTransitHmac = "vault:v1:example"
	if got, err := Digest(s); err != nil || got != digest {
		t.Fatalf("proof changed document digest %v %v", got, err)
	}
	s.LlmPromptTokensTotal++
	if got, err := Digest(s); err != nil || got == digest {
		t.Fatalf("lost integer precision: %v %v", got, err)
	}
	s.PeriodEnd = timestamppb.New(end.Add(-time.Nanosecond))
	if _, err := Digest(s); err == nil {
		t.Error("accepted a non-canonical month boundary")
	}
	s.PeriodEnd = timestamppb.New(end)
	s.StatementSchema = ""
	if _, err := Digest(s); err == nil {
		t.Error("assumed a document format for an untyped statement")
	}
}

func TestComplianceUsesTheFullCounterRange(t *testing.T) {
	for _, test := range []struct {
		met, completed int64
		want           int32
	}{
		{0, 0, 10000}, {0, 1, 0}, {2, 3, 6666}, {math.MaxInt64 - 1, math.MaxInt64, 9999},
	} {
		if got := ComplianceBasisPoints(test.met, test.completed); got != test.want {
			t.Errorf("%d/%d got %d want %d", test.met, test.completed, got, test.want)
		}
	}
}
