package postgres

import (
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestResolveSLAScheduleUsesOnlyTheSelectedCalendar(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	cal, err := st.UpsertBusinessCalendar(ctx, sess, &v1.BusinessCalendar{TenantId: tenant, Name: "Office", IanaTimezone: "Europe/Oslo", WeeklyWindowsJson: `[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]`, HolidayIsoDates: []string{"2026-05-18"}})
	if err != nil {
		t.Fatal(err)
	}
	always := &v1.SlaPolicy{TenantId: tenant, Name: "Every day"}
	office := &v1.SlaPolicy{TenantId: tenant, Name: "Business hours", CalendarId: cal.Id, TargetRules: []*v1.SlaTargetRule{{ResolutionTargetSecs: 3600}}}
	for _, pol := range []*v1.SlaPolicy{always, office} {
		if err := st.UpsertSlaPolicy(ctx, sess, pol); err != nil {
			t.Fatal(err)
		}
	}
	for _, requested := range []string{"", office.Id} {
		pol, c, err := st.ResolveSLASchedule(ctx, sess, tenant, requested, nil)
		if err != nil || pol.GetId() != office.Id || len(pol.TargetRules) != 1 || pol.TargetRules[0].ResolutionTargetSecs != 3600 || c.GetId() != cal.Id || c.IanaTimezone != cal.IanaTimezone || len(c.HolidayIsoDates) != 1 || c.HolidayIsoDates[0] != "2026-05-18" {
			t.Fatalf("business schedule: %v %v %v", pol, c, err)
		}
	}
	if p, c, err := st.ResolveSLASchedule(ctx, sess, tenant, always.Id, nil); err != nil || p.GetId() != always.Id || c != nil {
		t.Fatalf("continuous schedule: %v %v %v", p, c, err)
	}
	if p, c, err := st.ResolveSLASchedule(ctx, sess, tenant, id.NewV7(), nil); err != nil || p != nil || c != nil {
		t.Fatalf("unknown policy: %v %v %v", p, c, err)
	}
}
