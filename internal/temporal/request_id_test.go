package temporal

import (
	"context"
	"testing"

	"go.temporal.io/api/workflowservice/v1"
	"google.golang.org/grpc"
)

func TestWALRedeliveryUsesSameTemporalRequestID(t *testing.T) {
	for _, msg := range []interface{ GetRequestId() string }{
		&workflowservice.SignalWithStartWorkflowExecutionRequest{RequestId: "sdk"},
		&workflowservice.StartWorkflowExecutionRequest{RequestId: "sdk"},
		&workflowservice.SignalWorkflowExecutionRequest{RequestId: "sdk"},
		&workflowservice.RequestCancelWorkflowExecutionRequest{RequestId: "sdk"},
	} {
		calls := 0
		invoke := func(ctx context.Context, _ string, req, reply any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
			calls++
			want := "sdk"
			if calls > 1 {
				want = "same-event"
			}
			if got := req.(interface{ GetRequestId() string }).GetRequestId(); got != want {
				t.Fatalf("%T request ID %q, want %q", req, got, want)
			}
			return nil
		}
		for _, ctx := range []context.Context{t.Context(), context.WithValue(t.Context(), dispatchIDKey{}, "same-event")} {
			if err := bindDispatchID(ctx, "", msg, nil, nil, invoke); err != nil {
				t.Fatal(err)
			}
		}
		if calls != 2 {
			t.Fatal("missing calls")
		}
	}
}
