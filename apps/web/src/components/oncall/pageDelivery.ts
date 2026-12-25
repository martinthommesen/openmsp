import type { IncidentPage } from "@openmsp/rpc-contracts"
import type { Feedback } from "./Controls"
export function delivery(page: IncidentPage): Feedback {
  switch (page.deliveryStatus) {
    case "DELIVERED":
      return { tone: "success", message: "delivery confirmed" }
    case "SKIPPED":
      return { tone: "warning", message: "no notification sent" }
    case "DELIVERY_FAILED":
      return { tone: "warning", message: "delivery failed, retrying" }
    default:
      return { tone: "warning", message: "delivery pending confirmation" }
  }
}
