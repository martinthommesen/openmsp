package execution

import (
	"testing"
	"time"
)

func TestEdgeLeaseBoundaries(t *testing.T) {
	now := time.Now()
	for _, ttl := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute} {
		l := EdgeLease{Status: EdgeLeased, Epoch: 1, ExpiresAt: now.Add(ttl)}
		l.Until = l.Deadline(now)
		if l.Until != now.Add(min(ttl, time.Minute)) {
			t.Errorf("deadline for %s was %v", ttl, l.Until.Sub(now))
		}
		if l.Check(1, l.Until.Add(-time.Nanosecond)) != nil || l.Check(1, l.Until) == nil || l.Check(1, l.Until.Add(time.Nanosecond)) == nil {
			t.Errorf("wrong exclusive deadline: %s", ttl)
		}
		if l.Check(0, now) == nil || l.Check(2, now) == nil {
			t.Error("accepted unissued epoch")
		}
		if l.AfterTimeout(l.Until, "state_mutation") != EdgeFailed || l.AfterTimeout(l.ExpiresAt, "state_mutation") != EdgeFailed {
			t.Error("lost uncertain mutation")
		}
		if l.AfterTimeout(l.ExpiresAt, "read_only") != EdgeCancelled {
			t.Error("late read restarted")
		}
		if ttl > time.Minute && l.AfterTimeout(l.Until, "read_only") != EdgeQueued {
			t.Error("lapsed read not eligible")
		}
	}
}
