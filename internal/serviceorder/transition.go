package serviceorder

import (
	"fmt"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
)

// Completing the last child cannot close the order. The parent must still
// decide whether the entire wave succeeded or a sibling needs reversal.
func ItemTransition(parent, reason, target string, journal Journal) (string, string, error) {
	switch target {
	case "COMPLETED":
		if parent == "IN_PROGRESS" && journal.Phase == Fulfilled {
			return parent, reason, nil
		}
	case "CANCELLED":
		// A later wave may have been cancelled before it was dispatched.
		if (parent == "IN_PROGRESS" || parent == "COMPENSATION_FAILED") &&
			(journal.Phase == Compensated || journal.Phase == 0 || journal.Phase == Ready) {
			return parent, reason, nil
		}
	case "COMPENSATION_FAILED":
		if parent == "IN_PROGRESS" || parent == "COMPENSATION_FAILED" {
			return "COMPENSATION_FAILED", "One or more order items need operator review", nil
		}
	}
	return "", "", fmt.Errorf("%w: item state does not match the order operation", execution.ErrStaleOperation)
}

func ValidateTransition(order *v1.WorkItem, target string) error {
	switch target {
	case "IN_PROGRESS":
		if order.LifecycleState == "OPEN" || order.LifecycleState == "IN_PROGRESS" {
			return nil
		}
	case "COMPENSATION_FAILED":
		if order.LifecycleState == "IN_PROGRESS" || order.LifecycleState == "COMPENSATION_FAILED" {
			return nil
		}
	case "COMPLETED", "CANCELLED":
		if order.LifecycleState != "IN_PROGRESS" || len(order.OrderItems) == 0 {
			break
		}
		for _, item := range order.OrderItems {
			if target == "CANCELLED" && item.GetItemState() == "COMPLETED" && Action(item.OrderAction) == "noChange" {
				continue
			}
			if item.GetItemState() != target {
				return fmt.Errorf("%w: finish all items before closing the order", execution.ErrStaleOperation)
			}
		}
		return nil
	}
	return fmt.Errorf("%w: order state is managed by fulfillment", execution.ErrStaleOperation)
}
