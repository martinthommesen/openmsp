# -*- mode: Python -*-
# =============================================================================
# OpenMSP Canonical In-Cluster Live-Reload Orchestrator (`Tiltfile`)
# Runs 100% of Go, Effect-TS, TanStack, and Stateful/Platform workloads inside
# the `openmsp-dev` k3d cluster with `<1s` container `live_update` sync.
# =============================================================================

allow_k8s_contexts('k3d-openmsp-dev')
default_registry('localhost:5111', host_from_cluster='registry.openmsp.local:5111')

# Render the hardened Helm chart in `k3d-dev` profile
yaml = helm(
    './deploy/helm/openmsp',
    name='openmsp',
    namespace='openmsp',
    set=[
        'global.profile=k3d-dev',
        'global.imageRegistry=localhost:5111',
    ],
)
k8s_yaml(yaml)

# Group stateful & security plane vs. live-reloaded application containers in Tilt UI
k8s_resource('openmsp-pg-dev', labels=['1-data-plane'])
k8s_resource('openmsp-nats', labels=['1-data-plane'])
k8s_resource('openmsp-neo4j-projector', labels=['1-data-plane'])
k8s_resource('openmsp-seaweedfs', labels=['1-data-plane'])
k8s_resource('openmsp-openbao', labels=['2-security-and-workflow'])
k8s_resource('openmsp-spicedb', labels=['2-security-and-workflow'])
k8s_resource('openmsp-zitadel', labels=['2-security-and-workflow'])
k8s_resource('openmsp-temporal', labels=['2-security-and-workflow'])
k8s_resource('openmsp-embeddings', labels=['2-security-and-workflow'])

# Application workloads (wired to `docker_build(..., live_update=[...])` in Milestone 1)
k8s_resource('openmsp-control-plane', labels=['3-openmsp-apps'], resource_deps=['openmsp-pg-dev', 'openmsp-nats', 'openmsp-spicedb'])
k8s_resource('openmsp-worker-ts', labels=['3-openmsp-apps'], resource_deps=['openmsp-temporal', 'openmsp-control-plane'])
k8s_resource('openmsp-web', labels=['3-openmsp-apps'], resource_deps=['openmsp-control-plane'])
