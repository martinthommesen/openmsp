package id

import (
	"testing"
)

func TestUUIDv7AndDeterministicV5(t *testing.T) {
	prev := ""
	seen := make(map[string]bool, 256)
	for i := 0; i < 256; i++ {
		u := NewV7()
		if !IsUUID(u) {
			t.Fatalf("NewV7 produced invalid UUID: %q", u)
		}
		if u[14] != '7' {
			t.Fatalf("expected version 7 nibble, got %q in %q", u[14], u)
		}
		if seen[u] {
			t.Fatalf("duplicate UUIDv7 generated: %q", u)
		}
		seen[u] = true
		if prev != "" && u < prev {
			t.Fatalf("UUIDv7 not monotonic: prev=%s curr=%s", prev, u)
		}
		prev = u
	}

	fb1 := DeterministicV5("tenant:fjordbank-asa")
	fb2 := DeterministicV5("tenant:fjordbank-asa")
	if fb1 != fb2 || fb1 != DemoTenantFjordBankID {
		t.Fatalf("DeterministicV5 mismatch: %s vs %s", fb1, fb2)
	}
	if !IsUUID(fb1) || fb1[14] != '5' {
		t.Fatalf("expected valid UUIDv5, got %s", fb1)
	}
	if IsUUID("tenant-fjordbank") {
		t.Fatal("slug must not validate as UUID")
	}
	if CanonicalOrV5("actor", DemoActorAstridID) != DemoActorAstridID {
		t.Fatal("CanonicalOrV5 should preserve already-valid UUID")
	}
}
