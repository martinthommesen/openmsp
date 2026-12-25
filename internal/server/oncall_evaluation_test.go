package server

import (
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
)

func TestAutomaticPageTeam(t *testing.T) {
	for _, event := range []string{"ticket", "major", "critical", "sla"} {
		t.Run(event, func(t *testing.T) {
			c := commandClient(t, false)
			ctx := t.Context()
			s := c.cp.State
			first := c.createRotation(t)
			makePolicy := func(name string) *v1.EscalationPolicy {
				t.Helper()
				response, err := c.cp.UpsertEscalationPolicy(ctx, v101AuthReq(&v1.UpsertEscalationPolicyRequest{
					IdempotencyKey: id.NewV7(), TenantId: c.tenant, TeamId: first.TeamId, Name: name, TriggerOnSlaWarning: true, AutoTriggerMaxPriority: 2,
					Steps: []*v1.EscalationStep{{TargetKind: "schedule", TargetId: first.Id}},
				}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return response.Msg.Policy
			}
			makePolicy("Z secondary")
			winner := makePolicy("A primary")
			ticket := &v1.WorkItem{Id: id.NewV7(), TenantId: c.tenant, AssignedTeamId: id.NewV7(), Priority: 1, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET}
			d := commandDelivery{Actor: id.DemoActorAstridID, Role: "msp_lead", Ticket: ticket.Id}
			s.mu.Lock()
			s.workItems[ticket.Id] = ticket
			switch event {
			case "major", "critical":
				d.Alarm = id.NewV7()
				s.alarms[d.Alarm] = &v1.Alarm{Id: d.Alarm, TenantId: c.tenant, WorkItemId: ticket.Id, PerceivedSeverity: v1.SeverityLevel_SEVERITY_LEVEL_MAJOR}
				if event == "critical" {
					s.alarms[d.Alarm].PerceivedSeverity = v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL
				}
			case "sla":
				d.SLA = &sla.Escalation{TenantID: c.tenant, WorkItemID: ticket.Id, ThresholdKind: "warned_90"}
			}
			s.mu.Unlock()
			run := func() []*v1.IncidentPage {
				t.Helper()
				if err := s.evaluatePage(ctx, c.tenant, d); err != nil {
					t.Fatal(err)
				}
				res, err := c.cp.ListIncidentPages(ctx, v101AuthReq(&v1.ListIncidentPagesRequest{TenantId: c.tenant}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return res.Msg.Pages
			}
			if rows := run(); len(rows) != 0 {
				t.Fatalf("paged unrelated team: %v", rows)
			}
			s.mu.Lock()
			ticket.AssignedTeamId = first.TeamId
			s.mu.Unlock()
			rows := run()
			if len(rows) != 1 || rows[0].EscalationPolicyId != winner.Id {
				t.Fatalf("incorrect policy %v", rows)
			}
			want := map[string]string{"major": "auto_major_alarm", "critical": "auto_critical_alarm", "ticket": "auto_priority_p1", "sla": "sla_warned_90"}[event]
			if got := rows[0].TriggerReason; got != want {
				t.Errorf("trigger reason %q want %q", got, want)
			}
		})
	}
}
