# -*- mode: Python -*-
# =============================================================================
# OpenMSP Canonical In-Cluster Live-Reload Orchestrator (`Tiltfile`)
# Runs 100% of Go, Effect-TS, TanStack, and Stateful/Platform workloads inside
# the `openmsp-dev` k3d cluster with scoped build contexts and `live_update` sync.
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
        'objectStore.publicS3Endpoint=http://localhost:8333',
    ],
)
k8s_yaml(yaml)

# Group stateful & security plane vs. live-reloaded application containers in Tilt UI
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

# Build first-party multi-stage containers with strict `only=[...]` path filters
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
    live_update=[
        sync('./workers/worker-ts/dist', '/app/dist'),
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
    live_update=[
        sync('./workers/edge-worker/dist', '/app/dist'),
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
        'packages',
        'workers/worker-ts/package.json',
        'workers/edge-worker/package.json',
        'apps/web',
    ],
    live_update=[
        sync('./apps/web/dist', '/usr/share/nginx/html'),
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
    port_forwards=['3000:8080'],
    resource_deps=['openmsp-control-plane'],
)
