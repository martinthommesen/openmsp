export const checkoutApplication = (revision: string) => ({
  metadata: { name: "payments-checkout", namespace: "argocd" },
  spec: { destination: { name: "fjord-prod", namespace: "prod-payments" } },
  status: {
    resources: [{ kind: "Deployment", name: "checkout-api" }],
    sync: { status: "Synced", revision },
    health: { status: "Healthy" },
  },
})
