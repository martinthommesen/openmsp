package temporal

import (
	"context"
	"go.temporal.io/api/workflowservice/v1"
	"google.golang.org/grpc"
)

type dispatchIDKey struct{}

// The SDK generates a request ID per call. Redelivery after a lost reply is a
// new SDK call but the same provider operation, including SignalWithStart.
func bindDispatchID(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	if event, ok := ctx.Value(dispatchIDKey{}).(string); ok && event != "" {
		switch msg := req.(type) {
		case *workflowservice.StartWorkflowExecutionRequest:
			msg.RequestId = event
		case *workflowservice.SignalWithStartWorkflowExecutionRequest:
			msg.RequestId = event
		case *workflowservice.SignalWorkflowExecutionRequest:
			msg.RequestId = event
		case *workflowservice.RequestCancelWorkflowExecutionRequest:
			msg.RequestId = event
		}
	}
	return invoke(ctx, method, req, reply, cc, opts...)
}
