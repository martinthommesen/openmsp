package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"google.golang.org/protobuf/proto"
)

func TestSubjectProfileReview(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			email := "alex@example.test"
			reg := &v1.UpsertSubjectRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), ExternalIdpSubject: "sub-A", Email: email, DisplayName: "Alex", IsExternalGuest: true}
			put := func(m *v1.UpsertSubjectRequest) *v1.UpsertSubjectResponse {
				t.Helper()
				out, e := c.cp.UpsertSubject(ctx, v101AuthReq(m, c.token))
				if e != nil {
					t.Fatal(e)
				}
				return out.Msg
			}
			get := func(email string, ids ...string) []*v1.ResolvedSubject {
				t.Helper()
				out, e := c.cp.BatchResolveSubjects(ctx, v101AuthReq(&v1.BatchResolveSubjectsRequest{TenantId: c.tenant, SubjectPseudonymIds: ids, LookupByEmail: email}, c.token))
				if e != nil {
					t.Fatal(e)
				}
				return out.Msg.Subjects
			}
			first := put(reg)
			pid := first.SubjectPseudonymId
			if first.ProfileVersion != 1 || pid != id.CanonicalOrV5("actor", reg.ExternalIdpSubject) {
				t.Fatal(first)
			}
			if len(get("")) != 0 {
				t.Fatal("returned profiles without identifiers")
			}
			if entries := get(" ALEX@EXAMPLE.TEST ", pid, strings.ToUpper(pid)); len(entries) != 1 || entries[0].Email != email || !entries[0].IsExternalGuest {
				t.Fatalf("unexpected directory result: %v", entries)
			}
			erase := &v1.EraseSubjectPiiRequest{TenantId: c.tenant, SubjectPseudonymId: pid, IdempotencyKey: id.NewV7(), GdprRequestReference: "CASE-12"}
			if _, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(erase, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("missing version: %v", err)
			}
			erase.ExpectedProfileVersion = first.ProfileVersion
			other := proto.Clone(reg).(*v1.UpsertSubjectRequest)
			other.ExternalIdpSubject = "sub-B"
			other.IdempotencyKey = id.NewV7()
			if _, err := c.cp.UpsertSubject(ctx, v101AuthReq(other, c.token)); connect.CodeOf(err) != connect.CodeAlreadyExists {
				t.Fatalf("conflicting identifiers: %v", err)
			}
			edit := proto.Clone(reg).(*v1.UpsertSubjectRequest)
			edit.IdempotencyKey = id.NewV7()
			edit.DisplayName = "Updated name"
			edit.Email = "other@example.test"
			second := put(edit)
			if second.SubjectPseudonymId != pid || second.ProfileVersion != 2 {
				t.Fatal(second)
			}
			if _, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(erase, c.token)); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("stale version: %v", err)
			}
			if entries := get(edit.Email); len(entries) != 1 || entries[0].DisplayName != edit.DisplayName || entries[0].ProfileVersion != 2 || len(get(email)) != 0 {
				t.Fatalf("stale erase changed the profile %v", entries)
			}
			erase.IdempotencyKey = id.NewV7()
			erase.ExpectedProfileVersion = second.ProfileVersion
			erased, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(erase, c.token))
			if err != nil || !erased.Msg.DekShredded {
				t.Fatalf("erase: %v %v", erased, err)
			}
			again, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(erase, c.token))
			if err != nil || !proto.Equal(again.Msg, erased.Msg) {
				t.Fatalf("erase replay: %v %v", again, err)
			}
			if replay := put(reg); !proto.Equal(replay, first) {
				t.Fatal("registration replay changed")
			}
			edit.IdempotencyKey = id.NewV7()
			if _, err := c.cp.UpsertSubject(ctx, v101AuthReq(edit, c.token)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("revival: %v", err)
			}
			if entries := get("", pid); len(entries) != 1 || !entries[0].IsShredded || entries[0].Email != "" || entries[0].IsExternalGuest || entries[0].ProfileVersion != 3 || len(get(edit.Email)) != 0 {
				t.Fatalf("erased directory result: %v", entries)
			}
		})
	}
}

func TestSubjectHoldSurvivesProfileUpdate(t *testing.T) {
	for _, pg := range []bool{false, true} {
		c := commandClient(t, pg)
		ctx := t.Context()
		m := &v1.UpsertSubjectRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Email: "hold@example.test", IsPrivilegedNis2Role: true}
		first, err := c.cp.UpsertSubject(ctx, v101AuthReq(m, c.token))
		if err != nil {
			t.Fatal(err)
		}
		m.IsPrivilegedNis2Role = false
		m.DisplayName = "Updated"
		m.IdempotencyKey = id.NewV7()
		edit, err := c.cp.UpsertSubject(ctx, v101AuthReq(m, c.token))
		if err != nil || edit.Msg.SubjectPseudonymId != first.Msg.SubjectPseudonymId {
			t.Fatalf("edit: %v %v", edit, err)
		}
		res, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(&v1.EraseSubjectPiiRequest{TenantId: c.tenant, SubjectPseudonymId: edit.Msg.SubjectPseudonymId, ExpectedProfileVersion: edit.Msg.ProfileVersion, IdempotencyKey: id.NewV7(), GdprRequestReference: "DPO-24"}, c.token))
		if err != nil || res.Msg.DekShredded || !res.Msg.DeferredByNis2ForensicHold || !res.Msg.HoldExpiresAt.AsTime().After(time.Now().Add(179*24*time.Hour)) {
			t.Fatalf("expected active hold: %v %v", res, err)
		}
	}
}

type unavailableSubjectVault struct{ kms.Provider }

func (unavailableSubjectVault) UnwrapSubjectDEK(context.Context, string, string, string) ([]byte, error) {
	return nil, errors.New("unavailable key service")
}

func TestSubjectDirectoryFailureIsNotAnEmptyResult(t *testing.T) {
	c := commandClient(t, true)
	email := "outage@example.test"
	_, err := c.cp.UpsertSubject(t.Context(), v101AuthReq(&v1.UpsertSubjectRequest{TenantId: c.tenant, Email: email, IdempotencyKey: id.NewV7()}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	db := c.cp.State.PGStore
	db.KMS = unavailableSubjectVault{db.KMS}
	_, err = c.cp.BatchResolveSubjects(t.Context(), v101AuthReq(&v1.BatchResolveSubjectsRequest{TenantId: c.tenant, LookupByEmail: email}, c.token))
	if connect.CodeOf(err) != connect.CodeUnavailable || strings.Contains(err.Error(), "key service") {
		t.Fatalf("expected a generic directory error: %v", err)
	}
}

func TestErasureRemovesRoleLabelsAndPreservesAssignmentHistory(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			profile, err := c.cp.UpsertSubject(ctx, v101AuthReq(&v1.UpsertSubjectRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Email: "person@example.test", ExternalIdpSubject: id.NewV7()}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			pid := profile.Msg.SubjectPseudonymId
			grant := func(subject string) *v1.UpsertPartyRoleResponse {
				t.Helper()
				res, err := c.cp.UpsertPartyRole(ctx, v101AuthReq(&v1.UpsertPartyRoleRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), RoleName: "Personal label", EngagedSubjectId: subject, SpicedbRelation: "client_approver"}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return res.Msg
			}
			previous := grant(pid).PartyRoleId
			if _, err := c.cp.RevokePartyRole(ctx, v101AuthReq(&v1.RevokePartyRoleRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), PartyRoleId: previous}, c.token)); err != nil {
				t.Fatal(err)
			}
			active := grant(pid)
			encoded, err := proto.Marshal(active)
			if err != nil || strings.Contains(string(encoded), "Personal label") {
				t.Errorf("role receipt contains a personal label: %v", err)
			}
			other := grant(id.NewV7()).PartyRoleId
			check := func(erased bool) {
				t.Helper()
				history, err := c.cp.ListPartyRoles(ctx, v101AuthReq(&v1.ListPartyRolesRequest{TenantId: c.tenant}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				byID := map[string]*v1.PartyRole{}
				for _, role := range history.Msg.PartyRoles {
					byID[role.Id] = role
				}
				if role := byID[other]; role == nil || role.Status != "approved" || role.RoleName != "Personal label" {
					t.Errorf("unrelated assignment changed: %v", role)
				}
				for _, id := range []string{previous, active.PartyRoleId} {
					status, label := "approved", "Personal label"
					if erased || id == previous {
						status = "revoked"
					}
					if erased {
						label = ""
					}
					if role := byID[id]; role == nil || role.Status != status || role.RoleName != label {
						t.Errorf("role after erased=%v: %v", erased, role)
					}
				}
			}
			erase := &v1.EraseSubjectPiiRequest{TenantId: c.tenant, SubjectPseudonymId: pid, GdprRequestReference: "CASE-45", IdempotencyKey: id.NewV7(), ExpectedProfileVersion: profile.Msg.ProfileVersion + 1}
			if _, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(erase, c.token)); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatal(err)
			}
			check(false)
			erase.ExpectedProfileVersion = profile.Msg.ProfileVersion
			erase.IdempotencyKey = id.NewV7()
			if _, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(erase, c.token)); err != nil {
				t.Fatal(err)
			}
			check(true)
		})
	}
}
