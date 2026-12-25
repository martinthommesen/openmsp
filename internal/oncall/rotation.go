// Package oncall resolves a tenant's ordered rotation layers and temporary coverage.
package oncall

import (
	"fmt"
	"strings"
	"time"
	_ "time/tzdata"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func location(zone string) (*time.Location, error) {
	// "Local" depends on the machine serving the request.
	if zone == "Local" || zone == "" {
		return nil, fmt.Errorf("an IANA time zone is required")
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return nil, fmt.Errorf("invalid IANA time zone %q", zone)
	}
	return loc, nil
}

func ValidateLayers(zone string, layers []*v1.OnCallRotationLayer, now time.Time) ([]*v1.OnCallRotationLayer, error) {
	if _, err := location(zone); err != nil {
		return nil, err
	}
	if len(layers) == 0 {
		return nil, fmt.Errorf("at least one rotation layer is required")
	}
	out := make([]*v1.OnCallRotationLayer, len(layers))
	for i, layer := range layers {
		if len(layer.GetParticipantPseudonymIds()) == 0 {
			return nil, fmt.Errorf("layer %d requires a participant", i+1)
		}
		l := proto.CloneOf(layer)
		l.Name = strings.TrimSpace(l.Name)
		if l.Name == "" {
			l.Name = fmt.Sprintf("Layer %d", i+1)
		}
		if l.RotationIntervalHours == 0 {
			l.RotationIntervalHours = 168
		}
		if l.EffectiveFrom == nil {
			l.EffectiveFrom = timestamppb.New(now)
		}
		if err := validateTiming(l); err != nil {
			return nil, err
		}
		seen := make(map[string]bool, len(l.ParticipantPseudonymIds))
		for j, raw := range l.ParticipantPseudonymIds {
			subject := strings.ToLower(strings.TrimSpace(raw))
			if !id.IsUUID(subject) {
				return nil, fmt.Errorf("layer %q requires a valid participant UUID at position %d", l.Name, j+1)
			}
			if seen[subject] {
				return nil, fmt.Errorf("layer %q lists the same participant more than once", l.Name)
			}
			seen[subject] = true
			l.ParticipantPseudonymIds[j] = subject
		}
		out[i] = l
	}
	return out, nil
}

func validateTiming(l *v1.OnCallRotationLayer) error {
	if !l.GetEffectiveFrom().IsValid() {
		return fmt.Errorf("layer %q requires a valid effective_from", l.GetName())
	}
	if l.RotationIntervalHours < 1 || l.RotationIntervalHours > 8760 {
		return fmt.Errorf("layer %q rotation_interval_hours must be between 1 and 8760", l.Name)
	}
	if l.HandoffHourLocal < 0 || l.HandoffHourLocal > 23 {
		return fmt.Errorf("layer %q handoff_hour_local must be between 0 and 23", l.Name)
	}
	return nil
}

// wallHour represents a local calendar reading on a UTC scale for date arithmetic.
func wallHour(t time.Time, hour int32) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, int(hour), 0, 0, 0, time.UTC)
}

// handoff interprets the wall clock like Temporal's "compatible" disambiguation.
// Use the earlier instant in a fold. In a gap, the previous offset moves the
// handoff forward by the size of the gap without moving subsequent handoffs.
func handoff(wall time.Time, loc *time.Location) time.Time {
	_, before := wall.Add(-36 * time.Hour).In(loc).Zone()
	_, after := wall.Add(36 * time.Hour).In(loc).Zone()
	earlierOffset := wall.Add(-time.Duration(before) * time.Second)
	if before == after {
		return earlierOffset
	}
	if _, actual := earlierOffset.In(loc).Zone(); actual == before {
		return earlierOffset
	}
	laterOffset := wall.Add(-time.Duration(after) * time.Second)
	if _, actual := laterOffset.In(loc).Zone(); actual == after {
		return laterOffset
	}
	return earlierOffset
}

// slotAt is called only for active layers. Calendar rotations use the activation
// date as day zero. Other rotations count elapsed hours from the handoff grid,
// with slot zero covering the activation instant even if creation is mid-shift.
// Unix seconds cover the full protobuf timestamp range. time.Duration does not.
func slotAt(l *v1.OnCallRotationLayer, loc *time.Location, at time.Time) (int64, time.Time) {
	start := l.EffectiveFrom.AsTime()
	anchor := wallHour(start.In(loc), l.HandoffHourLocal)
	hours := int64(l.RotationIntervalHours)
	if hours%24 == 0 {
		days := hours / 24
		today := wallHour(at.In(loc), l.HandoffHourLocal)
		elapsed := (today.Unix() - anchor.Unix()) / 86400
		slot := max(int64(0), elapsed/days)
		edge := func(n int64) time.Time { return handoff(anchor.AddDate(0, 0, int(n*days)), loc) }
		if slot > 0 && at.Before(edge(slot)) {
			slot--
		}
		return slot, edge(slot + 1)
	}
	seconds := hours * 3600
	origin := handoff(anchor, loc).Unix()
	phase := (start.Unix() - origin) % seconds
	if phase < 0 {
		phase += seconds
	}
	first := start.Unix() - phase
	slot := (at.Unix() - first) / seconds
	return slot, time.Unix(first+(slot+1)*seconds, 0).UTC()
}

// Unavailable holds disabled and erased subjects for this tenant at resolution time.
type Unavailable map[string]bool

func (u Unavailable) Allows(subject string) bool {
	return id.IsUUID(subject) && !u[strings.ToLower(subject)]
}

func newer(a, b *v1.OnCallOverride) bool {
	if b == nil {
		return true
	}
	if c := a.CreatedAt.AsTime().Compare(b.CreatedAt.AsTime()); c != 0 {
		return c > 0
	}
	return a.Id > b.Id
}

// Resolve returns the first two distinct responders and the next time the roster
// needs re-evaluation. Unavailable participants retain their place in the calendar.
func Resolve(s *v1.OnCallSchedule, overrides []*v1.OnCallOverride, unavailable Unavailable, at time.Time) (*v1.ResolvedOnCallResponder, error) {
	loc, err := location(s.GetIanaTimezone())
	if err != nil {
		return nil, err
	}
	r := &v1.ResolvedOnCallResponder{ScheduleId: s.Id, ScheduleName: s.Name, TeamId: s.TeamId}
	consider := func(subject string) {
		if !unavailable.Allows(subject) {
			return
		}
		if r.PrimaryResponderPseudonymId == "" {
			r.PrimaryResponderPseudonymId = subject
		} else if r.SecondaryResponderPseudonymId == "" && subject != r.PrimaryResponderPseudonymId {
			r.SecondaryResponderPseudonymId = subject
		}
	}
	boundary := func(t time.Time) {
		if t.After(at) && (r.ShiftEndsAt == nil || t.Before(r.ShiftEndsAt.AsTime())) {
			if ts := timestamppb.New(t); ts.IsValid() {
				r.ShiftEndsAt = ts
			}
		}
	}
	applies := func(ov *v1.OnCallOverride) bool {
		return ov != nil && ov.ScheduleId == s.Id && ov.TenantId == s.TenantId &&
			ov.StartsAt.IsValid() && ov.EndsAt.IsValid() && ov.EndsAt.AsTime().After(ov.StartsAt.AsTime()) && unavailable.Allows(ov.ResponderPseudonymId)
	}
	var winner *v1.OnCallOverride
	for _, ov := range overrides {
		if !applies(ov) {
			continue
		}
		if !ov.StartsAt.AsTime().After(at) && ov.EndsAt.AsTime().After(at) && newer(ov, winner) {
			winner = ov
		}
	}
	if winner != nil {
		consider(winner.ResponderPseudonymId)
		r.ActiveOverride = true
		r.ActiveOverrideId = winner.Id
		boundary(winner.EndsAt.AsTime())
	}
	for _, ov := range overrides {
		if applies(ov) && newer(ov, winner) {
			boundary(ov.StartsAt.AsTime())
		}
	}
	// Current participants from other layers take precedence over successors.
	type rotation struct {
		ids   []string
		index int
	}
	var active []rotation
	for _, l := range s.Layers {
		if err := validateTiming(l); err != nil {
			return nil, err
		}
		if len(l.ParticipantPseudonymIds) == 0 {
			return nil, fmt.Errorf("empty rotation layer %q", l.Name)
		}
		if start := l.EffectiveFrom.AsTime(); at.Before(start) {
			boundary(start)
			continue
		}
		slot, next := slotAt(l, loc, at)
		boundary(next)
		ids := l.ParticipantPseudonymIds
		idx := int(slot % int64(len(ids)))
		consider(ids[idx])
		active = append(active, rotation{ids, idx})
	}
	for _, layer := range active {
		for offset := 1; offset < len(layer.ids) && r.SecondaryResponderPseudonymId == ""; offset++ {
			consider(layer.ids[(layer.index+offset)%len(layer.ids)])
		}
	}
	return r, nil
}

func Participants(layers []*v1.OnCallRotationLayer) []string {
	var ids []string
	for _, l := range layers {
		ids = append(ids, l.GetParticipantPseudonymIds()...)
	}
	return ids
}

// Roster groups overrides once so a tenant-wide read does not scan every
// override again for each schedule.
func Roster(schedules []*v1.OnCallSchedule, overrides []*v1.OnCallOverride, unavailable Unavailable, at time.Time) ([]*v1.ResolvedOnCallResponder, error) {
	bySchedule := make(map[string][]*v1.OnCallOverride)
	for _, ov := range overrides {
		if ov != nil && ov.EndsAt.AsTime().After(at) {
			bySchedule[ov.ScheduleId] = append(bySchedule[ov.ScheduleId], ov)
		}
	}
	out := make([]*v1.ResolvedOnCallResponder, 0, len(schedules))
	for _, sc := range schedules {
		r, err := Resolve(sc, bySchedule[sc.Id], unavailable, at)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}
