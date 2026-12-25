package server

import (
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"google.golang.org/protobuf/proto"
)

func TestBlueprintPublicationSeparatesContentFromDriftLock(t *testing.T) {
	_, _, srv, token, _ := v101StartMemServer(t)
	client := openmspv1connect.NewCatalogServiceClient(srv.Client(), srv.URL)
	apply := func(req *v1.ApplyBlueprintRequest, want connect.Code) *v1.Blueprint {
		t.Helper()
		res, err := client.ApplyBlueprint(t.Context(), v101AuthReq(req, token))
		if (want == 0 && err != nil) || (want != 0 && connect.CodeOf(err) != want) {
			t.Fatalf("apply %q v%d.%d: got %v, want %v", req.Title, req.MajorVersion, req.MinorVersion, err, want)
		}
		if err != nil {
			return nil
		}
		return res.Msg.Blueprint
	}
	r := &v1.ApplyBlueprintRequest{Key: "catalog.revision", MajorVersion: 1, Title: "Standard", JsonSchema: `{"type":"object","properties":{}}`, CelRules: &v1.BlueprintCelRules{TransitionGuardExpr: "true"}}
	r.MinorVersion = -1
	apply(r, connect.CodeInvalidArgument)
	r.MinorVersion = 0
	r.Kind = v1.BlueprintKind(999)
	apply(r, connect.CodeInvalidArgument)
	r.Kind = 0
	r.Status = v1.BlueprintStatus(999)
	apply(r, connect.CodeInvalidArgument)
	r.Status = 0
	r.MaxAutonomyTier = v1.AutonomyTier(999)
	apply(r, connect.CodeInvalidArgument)
	r.MaxAutonomyTier = 0
	r.UiFormLayoutJson = `{"sections":[{"title":"Billing","fields":["absent"]}]}`
	apply(r, connect.CodeInvalidArgument)
	r.UiFormLayoutJson = ""
	original := apply(r, 0)
	r.JsonSchema = `{ "properties": {}, "type": "object" }`
	r.UiFormLayoutJson = "{}"
	r.CelRules.TransitionGuardExpr = " true "
	if again := apply(r, 0); !proto.Equal(again, original) {
		t.Fatalf("retry changed published data: %v", again)
	}
	r.Title = "Other"
	apply(r, connect.CodeAlreadyExists)
	r.Title = original.Title
	r.CelRules.TransitionGuardExpr = "false"
	apply(r, connect.CodeAlreadyExists)
	r.CelRules.TransitionGuardExpr = "true"
	r.GitopsManaged = true
	var err error
	r.GitopsManifestSha256, err = blueprint.ComputeBlueprintProtoManifestSHA256(original)
	if err != nil {
		t.Fatal(err)
	}
	if !apply(r, 0).GitopsManaged {
		t.Fatal("could not acquire lock")
	}
	r.GitopsManaged = false
	r.ReleaseGitopsLocks = map[string]string{original.Id: r.GitopsManifestSha256}
	r.Title = "Changed while unlocking"
	apply(r, connect.CodeAlreadyExists)
	r.ReleaseGitopsLocks = nil
	r.Title = original.Title
	apply(r, connect.CodeFailedPrecondition)
	r.ReleaseGitopsLocks = map[string]string{original.Id: r.GitopsManifestSha256}
	r.MajorVersion = 2
	apply(r, connect.CodeFailedPrecondition)
	r.MajorVersion = 1
	r.ReleaseGitopsLocks[original.Id] = "stale"
	apply(r, connect.CodeAborted)
	r.ReleaseGitopsLocks[original.Id] = r.GitopsManifestSha256
	if apply(r, 0).GitopsManaged {
		t.Fatal("lock persisted after release")
	}
	r.ReleaseGitopsLocks = nil
	r.MinorVersion++
	r.Title = "New edition"
	if newer := apply(r, 0); newer.Id == original.Id {
		t.Fatal("minor revision reused published ID")
	}
	prev, err := client.GetBlueprint(t.Context(), v101AuthReq(&v1.GetBlueprintRequest{BlueprintId: original.Id}, token))
	if err != nil || !proto.Equal(prev.Msg.Blueprint, original) {
		t.Fatalf("old revision changed: %v, %v", prev, err)
	}
}
