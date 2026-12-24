# Stateful service startup and upgrades

The production chart runs three members per bundled Raft cluster. Place them on separate nodes. The headless Services `openmsp-openbao` and `openmsp-nats` publish peer DNS before readiness so the members can elect a leader. Configure application clients to use `openmsp-openbao-client:8200` and `openmsp-nats-client:4222`, which route only to ready pods. If supplying TLS material, include these names, their namespace-qualified equivalents and the per-pod DNS names in the certificate. The chart's cert-manager template includes them.

## Existing clusters

1. Back up Raft data and confirm that recovery shares and restore procedures are available. Check the member list and health of each cluster. Pause voluntary disruptions while reconciling the controllers.
2. Inspect `spec.podManagementPolicy` on both StatefulSets. Kubernetes treats it as immutable. If it is `OrderedReady`, arrange a controlled controller replacement with `Parallel` before a normal upgrade. Orphan the running pods and retain all PVCs. Keep names, selectors and claim templates unchanged. Have the new StatefulSet adopt the running pods. Perform this one controller at a time and confirm ownership and quorum before proceeding. Do not force a replacement that deletes the running members.
3. Check the client certificate names before rolling consumers. Verify a JetStream leader and stream replicas, OpenBao Raft membership and a Transit operation before permitting drains. A listening NATS port alone does not establish quorum.

## Fresh bundled OpenBao

1. Start with `bootstrapJob.enabled=false` and configure the seal provider. Set `openbao.autoUnseal.productionMode=manual` if operators will unseal members themselves. Auto-unseal still requires one initial cluster initialization. Leave `openbao.autoInit.enabled=false`. The chart rejects unattended initialization because the operator must take custody of recovery material.
2. Connect directly to pod 0 using its TLS name and trusted CA. Check `bao status`. On an empty cluster the health endpoint returns 501. If the cluster was previously initialized, recover it using its existing materials. Never initialize a second member independently.
3. From an authorized operator console run `bao operator init` once, with your organization's share count and threshold. Secure the initial token and distribute the recovery or unseal shares to their custodians. Keep this material out of Git, application secrets and CI logs. For a manual seal, unseal the initial member and each joining member with the required quorum of shares.
4. Verify the leader and three members using `bao operator raft list-peers`. Enable the Transit mount and issue a scoped application token for the configured Transit operations. Set the `openbao-token` key in `secrets.existingSecretName`. Revoke the initial root token following the cluster's operator procedure.
5. Enable bootstrap. Verify the Job completes and check a test key operation after a controlled restart. Roll one member at a time. The Job name includes the chart version and the complete pod template. A rerun follows the stored tenant policy and only assigns the initial administrator on provider creation. Manage subsequent administrators through the identity system.

For external OpenBao, disable `openbao.deployInCluster`, configure `openbao.externalAddress`, supply trusted TLS and the scoped token, and verify the external service before bootstrap.

## Local checks

With Helm, Docker, Python 3, PyYAML and OpenSSL installed, run `python3 scripts/check-chart.py` and `python3 scripts/check-stateful-images.py` at the repository root. The image test uses one disposable Raft node with test-only shares and an isolated JetStream node. It checks listener startup, manual unsealing, Transit across restart and readiness without a leader. Multi-node failover and disruption budgets must be checked on the target Kubernetes version.
