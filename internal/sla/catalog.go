package sla

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	ErrInvalid          = errors.New("invalid SLA configuration")
	ErrReferenced       = errors.New("reassign the tickets or policies using this record before deleting it")
	ErrCalendarNotFound = errors.New("calendar not found in this tenant")
	ErrNameTaken        = errors.New("this tenant already uses that name, choose another name or edit the existing record")
)

func PrepareCalendar(c *v1.BusinessCalendar) error {
	c.Name = strings.TrimSpace(c.Name)
	c.IanaTimezone = strings.TrimSpace(c.IanaTimezone)
	if c.Name == "" || c.IanaTimezone == "" {
		return fmt.Errorf("%w: name and IANA timezone are required", ErrInvalid)
	}
	c.WeeklyWindowsJson = strings.TrimSpace(c.WeeklyWindowsJson)
	if c.WeeklyWindowsJson == "" {
		c.WeeklyWindowsJson = "[]"
	}
	if c.HolidayIsoDates == nil {
		c.HolidayIsoDates = []string{}
	}
	if _, err := ParseCalendar(c.IanaTimezone, c.WeeklyWindowsJson, c.HolidayIsoDates); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if c.Id == "" {
		c.Id = id.NewV7()
	}
	return nil
}

func PreparePolicy(p *v1.SlaPolicy, now time.Time) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return fmt.Errorf("%w: policy name is required", ErrInvalid)
	}
	p.TierCode = strings.ToLower(strings.TrimSpace(p.TierCode))
	switch p.TierCode {
	case "":
		p.TierCode = "silver"
	case "platinum", "gold", "silver", "bronze":
	default:
		return fmt.Errorf("%w: unknown service tier", ErrInvalid)
	}
	p.CalendarId = strings.ToLower(strings.TrimSpace(p.CalendarId))
	if p.CalendarId != "" && !id.IsUUID(p.CalendarId) {
		return ErrCalendarNotFound
	}

	// Compare the same instants in memory, in the response and in PostgreSQL.
	if p.ValidFrom == nil {
		p.ValidFrom = timestamppb.New(now)
	}
	if !p.ValidFrom.IsValid() || (p.ValidUntil != nil && !p.ValidUntil.IsValid()) {
		return fmt.Errorf("%w: invalid policy dates", ErrInvalid)
	}
	p.ValidFrom = timestamppb.New(p.ValidFrom.AsTime().Truncate(time.Microsecond))
	if p.ValidUntil != nil {
		p.ValidUntil = timestamppb.New(p.ValidUntil.AsTime().Truncate(time.Microsecond))
		if !p.ValidUntil.AsTime().After(p.ValidFrom.AsTime()) {
			return fmt.Errorf("%w: end must be later than start", ErrInvalid)
		}
	}
	if p.TargetRules == nil {
		p.TargetRules = []*v1.SlaTargetRule{}
	}
	type selector struct {
		kind     v1.WorkItemKind
		priority int32
	}
	seen := make(map[selector]bool, len(p.TargetRules))
	for _, r := range p.TargetRules {
		if r == nil {
			return fmt.Errorf("%w: missing target", ErrInvalid)
		}
		if _, known := v1.WorkItemKind_name[int32(r.Kind)]; !known || r.Priority < 0 || r.Priority > 5 {
			return fmt.Errorf("%w: invalid work item type or priority", ErrInvalid)
		}
		key := selector{r.Kind, r.Priority}
		if seen[key] {
			return fmt.Errorf("%w: specify only one target per work item type and priority", ErrInvalid)
		}
		seen[key] = true
		if r.ResponseTargetSecs < 0 || r.ResolutionTargetSecs < 0 || (r.ResponseTargetSecs == 0 && r.ResolutionTargetSecs == 0) {
			return fmt.Errorf("%w: specify a positive response or resolution time and no negative times", ErrInvalid)
		}
	}
	if p.PauseOnStates == nil {
		p.PauseOnStates = []string{}
	}
	for i, state := range p.PauseOnStates {
		p.PauseOnStates[i] = strings.TrimSpace(state)
		if p.PauseOnStates[i] == "" {
			return fmt.Errorf("%w: pause state is empty", ErrInvalid)
		}
	}
	p.BreachRoutingSpecJson = strings.TrimSpace(p.BreachRoutingSpecJson)
	if p.BreachRoutingSpecJson == "" {
		p.BreachRoutingSpecJson = "{}"
	}
	if p.BreachRoutingSpecJson[0] != '{' || !json.Valid([]byte(p.BreachRoutingSpecJson)) {
		return fmt.Errorf("%w: breach routing must be a JSON object", ErrInvalid)
	}
	if p.Id == "" {
		p.Id = id.NewV7()
	}
	return nil
}

// CanAssign governs new obligations only. An expiring policy never silently
// removes a calendar from an existing ticket.
func CanAssign(p *v1.SlaPolicy, at time.Time) bool {
	return (p.ValidFrom == nil || !at.Before(p.ValidFrom.AsTime())) && (p.ValidUntil == nil || at.Before(p.ValidUntil.AsTime()))
}
