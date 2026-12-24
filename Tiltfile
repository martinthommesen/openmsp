# -*- mode: Python -*-
# =============================================================================
# OpenMSP Canonical In-Cluster Persistent Dev Orchestrator (`Tiltfile`)
# Runs 100% of Go, Effect-TS, TanStack, and Stateful/Platform workloads inside
# the `openmsp-dev` k3d cluster with scoped rebuild contexts.
# Unified local port map (zero host clashes with `deploy/k3d/k3d-cluster.yaml`):
#   - http://localhost:8080         Control Plane ConnectRPC, SCIM 2.0 & TMF v5
#   - http://localhost:9090/metrics Isolated Prometheus metrics
#   - http://localhost:5173         Operator Command Console & Client Portal
#   - http://localhost:8333         SeaweedFS S3 presigned attachment endpoint
# =============================================================================

allow_k8s_contexts('k3d-openmsp-dev')
default_registry('localhost:5111', host_from_cluster='registry.openmsp.local:5111')

# Ensure target namespace exists before applying Helm-rendered resources
k8s_yaml(blob('apiVersion: v1\nkind: Namespace\nmetadata:\n  name: openmsp\n'))

# Render the hardened Helm chart in `k3d-dev` profile with opt-in demo seeding
yaml = helm(
    './deploy/helm/openmsp',
    name='openmsp',
    namespace='openmsp',
    set=[
        'global.profile=k3d-dev',
        'global.imageRegistry=localhost:5111',
        'bootstrapJob.seedDemo=true',
        'objectStore.publicS3Endpoint=http://localhost:8333',
    ],
)
k8s_yaml(yaml)

# Group stateful & security plane vs. application workloads in Tilt UI
k8s_resource('openmsp-pg-dev', labels=['1-data-plane'])
k8s_resource('openmsp-nats', labels=['1-data-plane'])
k8s_resource('openmsp-neo4j-projector', labels=['1-data-plane'])
k8s_resource(
    'openmsp-seaweedfs',
    labels=['1-data-plane'],
    port_forwards=['8333:8333'],
)
k8s_resource('openmsp-openbao', labels=['2-security-and-workflow'])
k8s_resource(
    'openmsp-spicedb',
    labels=['2-security-and-workflow'],
    resource_deps=['openmsp-pg-dev'],
)
k8s_resource(
    'openmsp-zitadel',
    labels=['2-security-and-workflow'],
    resource_deps=['openmsp-pg-dev'],
)
k8s_resource(
    'openmsp-temporal',
    labels=['2-security-and-workflow'],
    resource_deps=['openmsp-pg-dev'],
)
k8s_resource('openmsp-embeddings', labels=['2-security-and-workflow'])

# Build first-party multi-stage containers with strict `only=[...]` path filters.
# Note: All runtime containers enforce `readOnlyRootFilesystem: true`, so Tilt triggers
# fast cached image rebuilds on source edits rather than mutating container filesystems.
docker_build(
    'localhost:5111/openmsp-bootstrap',
    context='.',
    dockerfile='./deploy/docker/Dockerfile.bootstrap',
    only=[
        'go.mod',
        'go.sum',
        'gen',
        'policies',
        'schemas',
        'internal',
        'cmd/openmsp-bootstrap',
    ],
)

docker_build(
    'localhost:5111/openmsp-control-plane',
    context='.',
    dockerfile='./deploy/docker/Dockerfile.control-plane',
    only=[
        'go.mod',
        'go.sum',
        'gen',
        'policies',
        'schemas',
        'internal',
        'cmd/control-plane',
    ],
)

docker_build(
    'localhost:5111/openmsp-worker-ts',
    context='.',
    dockerfile='./deploy/docker/Dockerfile.worker-ts',
    only=[
        'package.json',
        'pnpm-lock.yaml',
        'pnpm-workspace.yaml',
        'tsconfig.base.json',
        'packages',
        'workers/worker-ts',
        'workers/edge-worker/package.json',
        'apps/web/package.json',
    ],
)

docker_build(
    'localhost:5111/openmsp-edge-worker',
    context='.',
    dockerfile='./deploy/docker/Dockerfile.edge-worker',
    only=[
        'package.json',
        'pnpm-lock.yaml',
        'pnpm-workspace.yaml',
        'tsconfig.base.json',
        'packages',
        'workers/worker-ts/package.json',
        'workers/edge-worker',
        'apps/web/package.json',
    ],
)

docker_build(
    'localhost:5111/openmsp-web',
    context='.',
    dockerfile='./deploy/docker/Dockerfile.web',
    only=[
        'package.json',
        'pnpm-lock.yaml',
        'pnpm-workspace.yaml',
        'tsconfig.base.json',
        'deploy/docker/nginx-web.conf',
        'schemas/attachments/formats.json',
        'packages',
        'workers/worker-ts/package.json',
        'workers/edge-worker/package.json',
        'apps/web',
    ],
)

# Application workloads & ordered bootstrap dependencies
k8s_resource(
    'openmsp-control-plane',
    labels=['3-openmsp-apps'],
    port_forwards=['8080:8080', '9090:9090'],
    resource_deps=['openmsp-pg-dev', 'openmsp-nats', 'openmsp-spicedb', 'openmsp-openbao'],
)
k8s_resource(
    'openmsp-worker-ts',
    labels=['3-openmsp-apps'],
    resource_deps=['openmsp-temporal', 'openmsp-control-plane'],
)
k8s_resource(
    'openmsp-web',
    labels=['3-openmsp-apps'],
    port_forwards=['5173:8080'],
    resource_deps=['openmsp-control-plane'],
)
