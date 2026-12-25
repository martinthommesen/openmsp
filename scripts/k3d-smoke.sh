#!/usr/bin/env bash
# =============================================================================
# OpenMSP v1.0.1 Production GA — Live k3d + Helm 1.0.1 Smoke Gate
# =============================================================================
# Self-bootstraps SHA-256-verified `kubectl`, `helm`, and `k3d` into
# `~/.local/bin` when absent, validates Helm `k3d-dev` & fail-closed
# `production-ha` guardrails, builds all 5 production container images, deploys
# the stack into an ephemeral `k3d` Kubernetes cluster (or a clearly labeled
# `[DOCKER-FALLBACK]` network consuming the exact Helm-rendered env & args on
# hosts lacking CONFIG_KEYS), verifies `/livez`, `/readyz`, `/auth/config`,
# isolated `:9090/metrics` with nonzero seeded fleet gauges, ConnectRPC,
# SCIM 2.0, TMF621/TMF635 signed usage statements, and Web Nginx proxying,
# and tears down cleanly on exit.
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_BIN="${HOME}/.local/bin"
mkdir -p "${LOCAL_BIN}"
export PATH="${LOCAL_BIN}:${PATH}"

KUBECTL_VERSION="${OPENMSP_KUBECTL_VERSION:-v1.31.4}"
HELM_VERSION="${OPENMSP_HELM_VERSION:-v3.16.4}"
K3D_VERSION="${OPENMSP_K3D_VERSION:-v5.8.3}"
K3S_IMAGE="${OPENMSP_K3S_IMAGE:-rancher/k3s:v1.32.2-k3s1}"
CLUSTER_NAME="${OPENMSP_K3D_CLUSTER:-openmsp-v1-smoke-$$}"
NAMESPACE="${OPENMSP_K3D_NAMESPACE:-openmsp}"
IMAGE_TAG="${OPENMSP_IMAGE_TAG:-1.0.1}"
REGISTRY="ghcr.io/martinthommesen"

UNAME_M="$(uname -m)"
case "${UNAME_M}" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported CPU architecture: ${UNAME_M}" >&2
    exit 1
    ;;
esac

PF_PIDS=()
CLUSTER_CREATED=0
DOCKER_NET=""
DOCKER_CONTAINERS=()
SEAWEED_TMP_DIR=""
SMOKE_BACKEND_LABEL="[K3D-CLUSTER]"
KUBECONFIG_FILE="$(mktemp)"
export KUBECONFIG="${KUBECONFIG_FILE}"

cleanup() {
  local exit_code=$?
  for pid in "${PF_PIDS[@]:-}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
    fi
  done
  if [[ "${#DOCKER_CONTAINERS[@]}" -gt 0 ]]; then
    if [[ "${exit_code}" -ne 0 ]]; then
      echo "=== ${SMOKE_BACKEND_LABEL} Container topology smoke failed (exit=${exit_code}); dumping container logs ===" >&2
      for cname in "${DOCKER_CONTAINERS[@]}"; do
        echo "--- Logs for ${cname} ---" >&2
        docker logs --tail 60 "${cname}" >&2 || true
      done
    fi
    docker rm -f "${DOCKER_CONTAINERS[@]}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${DOCKER_NET}" ]]; then
    docker network rm "${DOCKER_NET}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${SEAWEED_TMP_DIR}" && -d "${SEAWEED_TMP_DIR}" ]]; then
    rm -rf "${SEAWEED_TMP_DIR}" || true
  fi
  if [[ "${CLUSTER_CREATED}" -eq 1 ]]; then
    if [[ "${exit_code}" -ne 0 ]]; then
      echo "=== ${SMOKE_BACKEND_LABEL} Smoke failed (exit=${exit_code}); dumping cluster diagnostics ===" >&2
      kubectl -n "${NAMESPACE}" get pods,jobs,pvc,svc -o wide >&2 || true
      kubectl -n "${NAMESPACE}" get events --sort-by=.lastTimestamp | tail -n 40 >&2 || true
      for pod in $(kubectl -n "${NAMESPACE}" get pods -o jsonpath='{.items[*].metadata.name}' 2>/dev/null || true); do
        echo "--- Logs for ${pod} ---" >&2
        kubectl -n "${NAMESPACE}" logs "${pod}" --all-containers=true --tail=60 >&2 || true
      done
    fi
    echo "Tearing down ephemeral k3d cluster ${CLUSTER_NAME}..."
    k3d cluster delete "${CLUSTER_NAME}" >/dev/null 2>&1 || true
  fi
  rm -f "${KUBECONFIG_FILE}"
}
trap cleanup EXIT

ensure_kubectl() {
  if command -v kubectl >/dev/null 2>&1; then
    return 0
  fi
  echo "Installing SHA-256-verified kubectl ${KUBECTL_VERSION} (${ARCH}) into ${LOCAL_BIN}..."
  local tmpdir
  tmpdir="$(mktemp -d)"
  curl -fsSL -o "${tmpdir}/kubectl" "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl"
  curl -fsSL -o "${tmpdir}/kubectl.sha256" "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl.sha256"
  echo "$(cat "${tmpdir}/kubectl.sha256")  ${tmpdir}/kubectl" | sha256sum -c - >/dev/null
  install -m 0755 "${tmpdir}/kubectl" "${LOCAL_BIN}/kubectl"
  rm -rf "${tmpdir}"
}

ensure_helm() {
  if command -v helm >/dev/null 2>&1; then
    return 0
  fi
  echo "Installing SHA-256-verified helm ${HELM_VERSION} (${ARCH}) into ${LOCAL_BIN}..."
  local tmpdir
  tmpdir="$(mktemp -d)"
  local archive="helm-${HELM_VERSION}-linux-${ARCH}.tar.gz"
  curl -fsSL -o "${tmpdir}/${archive}" "https://get.helm.sh/${archive}"
  curl -fsSL -o "${tmpdir}/${archive}.sha256sum" "https://get.helm.sh/${archive}.sha256sum"
  (cd "${tmpdir}" && sha256sum -c "${archive}.sha256sum" >/dev/null)
  tar -xzf "${tmpdir}/${archive}" -C "${tmpdir}"
  install -m 0755 "${tmpdir}/linux-${ARCH}/helm" "${LOCAL_BIN}/helm"
  rm -rf "${tmpdir}"
}

ensure_k3d() {
  if command -v k3d >/dev/null 2>&1 && k3d version 2>/dev/null | grep -Fq "${K3D_VERSION}"; then
    return 0
  fi
  echo "Installing SHA-256-verified k3d ${K3D_VERSION} (${ARCH}) into ${LOCAL_BIN}..."
  local tmpdir
  tmpdir="$(mktemp -d)"
  local bin_name="k3d-linux-${ARCH}"
  curl -fsSL -o "${tmpdir}/${bin_name}" "https://github.com/k3d-io/k3d/releases/download/${K3D_VERSION}/${bin_name}"
  curl -fsSL -o "${tmpdir}/checksums.txt" "https://github.com/k3d-io/k3d/releases/download/${K3D_VERSION}/checksums.txt"
  local expected_sha
  expected_sha="$(awk -v target="${bin_name}" '$2 == target || $2 == "./" target || $2 == "_dist/" target { print $1; exit }' "${tmpdir}/checksums.txt")"
  if [[ -z "${expected_sha}" ]]; then
    echo "Failed to locate ${bin_name} in k3d checksums.txt" >&2
    rm -rf "${tmpdir}"
    exit 1
  fi
  echo "${expected_sha}  ${tmpdir}/${bin_name}" | sha256sum -c - >/dev/null
  install -m 0755 "${tmpdir}/${bin_name}" "${LOCAL_BIN}/k3d"
  rm -rf "${tmpdir}"
}

extract_helm_container_spec() {
  local yaml_file="$1"
  local target_kind="$2"
  local target_name_prefix="$3"
  local target_container="$4"
  local out_env_file="$5"
  local out_args_file="${6:-}"
  local secrets_json="$7"

  python3 - "${yaml_file}" "${target_kind}" "${target_name_prefix}" "${target_container}" "${out_env_file}" "${out_args_file}" "${secrets_json}" <<'PYEOF'
import json
import re
import sys

yaml_path, target_kind, name_prefix, container_name, env_out, args_out, secrets_raw = sys.argv[1:8]
secrets = json.loads(secrets_raw)

with open(yaml_path, "r", encoding="utf-8") as fh:
    content = fh.read()

def unquote(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return json.loads(val)
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    return val

docs = re.split(r"(?m)^---\s*$", content)
matched_doc = None
for doc in docs:
    kind_m = re.search(r"(?m)^kind:\s*(\S+)\s*$", doc)
    meta_m = re.search(r"(?ms)^metadata:\s*\n((?:  [^\n]*\n?)*)", doc)
    if not kind_m or not meta_m:
        continue
    if kind_m.group(1).strip() != target_kind:
        continue
    name_m = re.search(r"(?m)^  name:\s*(\S+)\s*$", meta_m.group(1))
    if not name_m:
        continue
    doc_name = unquote(name_m.group(1))
    if doc_name == name_prefix or doc_name.startswith(name_prefix):
        matched_doc = doc
        break

if matched_doc is None:
    sys.stderr.write(f"Failed to locate {target_kind}/{name_prefix}* in rendered Helm manifest\n")
    sys.exit(1)

lines = matched_doc.splitlines()
in_containers = False
containers_indent = -1
in_target = False
target_indent = -1
section = None
section_indent = -1

args = []
env_pairs = []
cur_env = None

def flush_env():
    global cur_env
    if not cur_env:
        return
    name = cur_env.get("name")
    if not name:
        cur_env = None
        return
    if "value" in cur_env:
        env_pairs.append((name, cur_env["value"]))
    elif "secretKey" in cur_env:
        key = cur_env["secretKey"]
        if key in secrets:
            env_pairs.append((name, secrets[key]))
        elif not cur_env.get("optional", False):
            sys.stderr.write(f"Missing smoke secret mapping for secretKeyRef key={key!r} (env {name})\n")
            sys.exit(1)
    cur_env = None

for raw in lines:
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
        continue
    indent = len(raw) - len(raw.lstrip(" "))

    if stripped == "containers:":
        in_containers = True
        containers_indent = indent
        in_target = False
        continue

    if in_containers and indent <= containers_indent and stripped != "containers:":
        if in_target:
            flush_env()
        in_containers = False
        in_target = False

    if not in_containers:
        continue

    m_cname = re.match(r"^-\s+name:\s*(.+)$", stripped)
    if m_cname and indent == containers_indent + 2:
        if in_target:
            flush_env()
            break
        if unquote(m_cname.group(1)) == container_name:
            in_target = True
            target_indent = indent
            section = None
        continue

    if not in_target:
        continue

    if indent <= target_indent:
        flush_env()
        break

    if indent == target_indent + 2 and stripped.endswith(":") and not stripped.startswith("- "):
        flush_env()
        key = stripped[:-1]
        if key in ("env", "args"):
            section = key
            section_indent = indent
        else:
            section = None
        continue

    if section == "args" and indent > section_indent:
        m_arg = re.match(r"^-\s+(.+)$", stripped)
        if m_arg:
            args.append(unquote(m_arg.group(1)))
    elif section == "env" and indent > section_indent:
        m_env_name = re.match(r"^-\s+name:\s*(.+)$", stripped)
        if m_env_name and indent == section_indent + 2:
            flush_env()
            cur_env = {"name": unquote(m_env_name.group(1))}
            continue
        if cur_env is not None:
            m_val = re.match(r"^value:\s*(.*)$", stripped)
            if m_val:
                cur_env["value"] = unquote(m_val.group(1))
                continue
            m_skey = re.match(r"^key:\s*(.+)$", stripped)
            if m_skey:
                cur_env["secretKey"] = unquote(m_skey.group(1))
                continue
            m_opt = re.match(r"^optional:\s*(true|false)$", stripped)
            if m_opt:
                cur_env["optional"] = m_opt.group(1) == "true"
                continue

flush_env()

if not env_pairs:
    sys.stderr.write(f"Extracted zero env vars for {target_kind}/{name_prefix}* container={container_name}\n")
    sys.exit(1)

with open(env_out, "w", encoding="utf-8") as ef:
    for k, v in env_pairs:
        ef.write(f"{k}={v}\n")

if args_out:
    with open(args_out, "w", encoding="utf-8") as af:
        for a in args:
            af.write(f"{a}\n")
PYEOF
}

ensure_kubectl
ensure_helm
ensure_k3d

echo "=== 1. Validating Helm ${IMAGE_TAG} Chart (--strict + ODA parity + production-ha fail-closed gates) ==="
helm lint --strict "${REPO_ROOT}/deploy/helm/openmsp"
DEV_RENDER_CHECK="$(helm template openmsp "${REPO_ROOT}/deploy/helm/openmsp" --set global.profile=k3d-dev)"
grep -Fq 'value: "26214400"' <<<"${DEV_RENDER_CHECK}"
if grep -qE 'e\+0[0-9]' <<<"${DEV_RENDER_CHECK}"; then
  echo "Detected scientific notation in rendered k3d-dev manifest (D01 regression)!" >&2
  exit 1
fi
diff -u \
  <(grep -vE '^[[:space:]]*(#|---|$)' "${REPO_ROOT}/deploy/oda-canvas/openmsp-oda-component.yaml") \
  <(helm template openmsp "${REPO_ROOT}/deploy/helm/openmsp" -n openmsp -s templates/oda-component.yaml --set global.odaCanvas.emitComponentCRD=true | grep -vE '^[[:space:]]*(#|---|$)')
if helm template openmsp "${REPO_ROOT}/deploy/helm/openmsp" \
  --set global.profile=production-ha \
  --set secrets.existingSecretName=openmsp-prod-secrets \
  --set secrets.edgeMtlsSecretName=openmsp-edge-spiffe-tls \
  --set bootstrapJob.initialProvider.slug=nordic-msp \
  --set bootstrapJob.initialProvider.name=NordicCloudMSP \
  --set bootstrapJob.initialProvider.adminSubjectId=oidc-admin-1 \
  --set objectStore.deploySeaweedFsInCluster=false \
  --set objectStore.externalS3Endpoint=http://insecure-s3.internal:8333 >/dev/null 2>&1; then
  echo "Expected production-ha with non-HTTPS externalS3Endpoint to fail closed!" >&2
  exit 1
fi

echo "=== 2. Building all 5 OpenMSP v${IMAGE_TAG} production container images ==="
APP_IMAGES=(
  "${REGISTRY}/openmsp-bootstrap:${IMAGE_TAG}"
  "${REGISTRY}/openmsp-control-plane:${IMAGE_TAG}"
  "${REGISTRY}/openmsp-worker-ts:${IMAGE_TAG}"
  "${REGISTRY}/openmsp-edge-worker:${IMAGE_TAG}"
  "${REGISTRY}/openmsp-web:${IMAGE_TAG}"
)
DOCKER_BUILD_OPTS=()
K3D_EXTRA_ARGS=()
if [[ -n "${SSL_CERT_FILE:-}" && -f "${SSL_CERT_FILE}" ]]; then
  DOCKER_BUILD_OPTS+=(--secret "id=host_ca_bundle,src=${SSL_CERT_FILE}")
  K3D_EXTRA_ARGS+=(--volume "${SSL_CERT_FILE}:/etc/ssl/certs/ca-certificates.crt@all")
fi
docker build "${DOCKER_BUILD_OPTS[@]}" -f "${REPO_ROOT}/deploy/docker/Dockerfile.bootstrap" -t "${REGISTRY}/openmsp-bootstrap:${IMAGE_TAG}" "${REPO_ROOT}"
docker build "${DOCKER_BUILD_OPTS[@]}" -f "${REPO_ROOT}/deploy/docker/Dockerfile.control-plane" -t "${REGISTRY}/openmsp-control-plane:${IMAGE_TAG}" "${REPO_ROOT}"
docker build "${DOCKER_BUILD_OPTS[@]}" -f "${REPO_ROOT}/deploy/docker/Dockerfile.worker-ts" -t "${REGISTRY}/openmsp-worker-ts:${IMAGE_TAG}" "${REPO_ROOT}"
docker build "${DOCKER_BUILD_OPTS[@]}" -f "${REPO_ROOT}/deploy/docker/Dockerfile.edge-worker" -t "${REGISTRY}/openmsp-edge-worker:${IMAGE_TAG}" "${REPO_ROOT}"
docker build "${DOCKER_BUILD_OPTS[@]}" -f "${REPO_ROOT}/deploy/docker/Dockerfile.web" -t "${REGISTRY}/openmsp-web:${IMAGE_TAG}" "${REPO_ROOT}"

echo "=== 3. Pre-pulling backing service images on host Docker daemon ==="
USE_REAL_K3D=0
if [[ -d /proc/sys/kernel/keys || "${GITHUB_ACTIONS:-}" == "true" ]]; then
  USE_REAL_K3D=1
  SMOKE_BACKEND_LABEL="[K3D-CLUSTER]"
else
  SMOKE_BACKEND_LABEL="[DOCKER-FALLBACK]"
fi
BACKING_IMAGES=(
  "pgvector/pgvector:pg17"
  "nats:2.10.24-alpine"
  "authzed/spicedb:v1.39.1"
  "quay.io/openbao/openbao:2.1.0"
  "neo4j:5.26-community"
  "chrislusf/seaweedfs:3.80"
  "temporalio/auto-setup:1.26.2"
)
PREPULL_IMAGES=("${BACKING_IMAGES[@]}")
if [[ "${USE_REAL_K3D}" -eq 1 ]]; then
  PREPULL_IMAGES+=("${K3S_IMAGE}")
fi
PULL_PIDS=()
for img in "${PREPULL_IMAGES[@]}"; do
  if ! docker image inspect "${img}" >/dev/null 2>&1; then
    docker pull -q "${img}" >/dev/null &
    PULL_PIDS+=("$!")
  fi
done
for pid in "${PULL_PIDS[@]:-}"; do
  if [[ -n "${pid}" ]]; then
    wait "${pid}"
  fi
done

allocate_unique_smoke_ports() {
  local ports_str
  ports_str="$(python3 -c 'import socket
socks = [socket.socket() for _ in range(4)]
for s in socks:
    s.bind(("127.0.0.1", 0))
print(" ".join(str(s.getsockname()[1]) for s in socks))
for s in socks:
    s.close()')"
  read -r CP_PORT METRICS_PORT WEB_PORT WORKER_HEALTH_PORT <<<"${ports_str}"
}

wait_http_ok() {
  local url="$1"
  local label="$2"
  for _ in $(seq 1 60); do
    if curl -fsS "${url}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "Timed out waiting for ${label} at ${url}" >&2
  return 1
}

if [[ "${USE_REAL_K3D}" -eq 1 ]]; then
  echo "=== 4. ${SMOKE_BACKEND_LABEL} Creating ephemeral k3d cluster ${CLUSTER_NAME} & importing images ==="
  CLUSTER_CREATED=1
  k3d cluster create "${CLUSTER_NAME}" \
    --image "${K3S_IMAGE}" \
    --agents 0 \
    --wait \
    --timeout 180s \
    --k3s-arg "--disable=traefik@server:0" \
    "${K3D_EXTRA_ARGS[@]}"

  # Docker's containerd store can export a multi-platform index without the
  # blobs for other architectures. Stream only the node's platform and let
  # pipefail propagate import failures before Helm starts waiting for pods.
  docker image save --platform "linux/${ARCH}" "${APP_IMAGES[@]}" "${BACKING_IMAGES[@]}" |
    docker exec -i "k3d-${CLUSTER_NAME}-server-0" ctr --address /run/k3s/containerd/containerd.sock -n k8s.io images import --local --platform "linux/${ARCH}" -

  echo "=== 5. ${SMOKE_BACKEND_LABEL} Installing OpenMSP Helm chart v${IMAGE_TAG} into namespace ${NAMESPACE} ==="
  helm install openmsp "${REPO_ROOT}/deploy/helm/openmsp" \
    --namespace "${NAMESPACE}" \
    --create-namespace \
    --set global.profile=k3d-dev \
    --set bootstrapJob.seedDemo=true \
    --set embeddings.deployInCluster=false \
    --set zitadel.deployInCluster=false \
    --set postgresql.devStorageSize=1Gi \
    --set nats.storageSize=1Gi \
    --set neo4j.storageSize=2Gi \
    --set objectStore.storageSize=1Gi \
    --set neo4j.resources.requests.cpu=100m \
    --set neo4j.resources.requests.memory=384Mi \
    --set neo4j.memory.heapInitial=128m \
    --set neo4j.memory.heapMax=256m \
    --set neo4j.memory.pagecache=128m \
    --wait \
    --timeout 7m

  echo "=== 6. ${SMOKE_BACKEND_LABEL} Verifying Bootstrap Job completion & Pod readiness ==="
  kubectl -n "${NAMESPACE}" wait --for=condition=complete job -l app.kubernetes.io/name=openmsp-bootstrap --timeout=120s
  kubectl -n "${NAMESPACE}" get pods -o wide

  allocate_unique_smoke_ports
  kubectl -n "${NAMESPACE}" port-forward svc/openmsp-control-plane "${CP_PORT}:8080" "${METRICS_PORT}:9090" >/dev/null 2>&1 &
  PF_PIDS+=("$!")
  kubectl -n "${NAMESPACE}" port-forward svc/openmsp-web "${WEB_PORT}:80" >/dev/null 2>&1 &
  PF_PIDS+=("$!")
  kubectl -n "${NAMESPACE}" port-forward deploy/openmsp-worker-ts "${WORKER_HEALTH_PORT}:8081" >/dev/null 2>&1 &
  PF_PIDS+=("$!")
else
  echo "=== 4. ${SMOKE_BACKEND_LABEL} Host microVM kernel lacks CONFIG_KEYS (/proc/sys/kernel/keys); k3d cluster test SKIPPED — extracting actual Helm-rendered envs & args into Docker topology ==="
  SEAWEED_TMP_DIR="$(mktemp -d)"
  chmod 0755 "${SEAWEED_TMP_DIR}"

  RENDERED_HELM_YAML="${SEAWEED_TMP_DIR}/rendered-helm.yaml"
  helm template openmsp "${REPO_ROOT}/deploy/helm/openmsp" \
    --namespace "${NAMESPACE}" \
    --set global.profile=k3d-dev \
    --set bootstrapJob.seedDemo=true \
    --set embeddings.deployInCluster=false \
    --set zitadel.deployInCluster=false \
    --set objectStore.publicS3Endpoint=http://localhost:8333 > "${RENDERED_HELM_YAML}"

  DOCKER_NET="openmsp-v1-smoke-net-$$"
  docker network create "${DOCKER_NET}" >/dev/null

  PG_SUPER_PW="openmsp-smoke-pg-super"
  PG_APP_PW="openmsp-smoke-pg-app"
  PG_WAL_PW="openmsp-smoke-pg-wal"
  BAO_TOK="openmsp-smoke-bao-root"
  SPICE_PSK="openmsp-smoke-spicedb-psk-100"
  NEO_PW="openmsp-smoke-neo4j-secret"
  S3_AK="openmsp-smoke-s3-ak"
  S3_SK="openmsp-smoke-s3-secret-key-01234567"

  SMOKE_SECRETS_JSON="$(jq -cn \
    --arg pgSuper "${PG_SUPER_PW}" \
    --arg pgApp "${PG_APP_PW}" \
    --arg pgWal "${PG_WAL_PW}" \
    --arg baoTok "${BAO_TOK}" \
    --arg spicePsk "${SPICE_PSK}" \
    --arg neoPw "${NEO_PW}" \
    --arg s3Ak "${S3_AK}" \
    --arg s3Sk "${S3_SK}" \
    '{
      "postgres-superuser-password": $pgSuper,
      "postgres-platform-password": $pgSuper,
      "postgres-app-password": $pgApp,
      "postgres-wal-password": $pgWal,
      "neo4j-password": $neoPw,
      "spicedb-preshared-key": $spicePsk,
      "openbao-token": $baoTok,
      "seaweedfs-s3-access-key": $s3Ak,
      "seaweedfs-s3-secret-key": $s3Sk,
      "edge-token-aead-key": "0123456789abcdef0123456789abcdef",
      "openbao-transit-hmac-key": "dev-openbao-transit-hmac-32byte!",
      "capability-signing-key": "dev-capability-jti-hmac-32byte!!",
      "pseudonym-email-pepper": "dev-gdpr-email-hmac-32byte-pep!!",
      "zitadel-masterkey": "MasterkeyNeedsToHave32Characters"
    }')"

  # Extract the exact Helm-rendered environment variables & args so any D01/D02/D07/D18 chart defect fails here too!
  BOOTSTRAP_ENV_FILE="${SEAWEED_TMP_DIR}/bootstrap.env"
  BOOTSTRAP_ARGS_FILE="${SEAWEED_TMP_DIR}/bootstrap.args"
  CP_ENV_FILE="${SEAWEED_TMP_DIR}/control-plane.env"
  WORKER_ENV_FILE="${SEAWEED_TMP_DIR}/worker-ts.env"
  extract_helm_container_spec "${RENDERED_HELM_YAML}" "Job" "openmsp-bootstrap-" "bootstrap" "${BOOTSTRAP_ENV_FILE}" "${BOOTSTRAP_ARGS_FILE}" "${SMOKE_SECRETS_JSON}"
  extract_helm_container_spec "${RENDERED_HELM_YAML}" "Deployment" "openmsp-control-plane" "control-plane" "${CP_ENV_FILE}" "" "${SMOKE_SECRETS_JSON}"
  extract_helm_container_spec "${RENDERED_HELM_YAML}" "Deployment" "openmsp-worker-ts" "worker-ts" "${WORKER_ENV_FILE}" "" "${SMOKE_SECRETS_JSON}"

  start_net_container() {
    local cname="$1"
    shift
    docker run -d --name "${cname}" --network "${DOCKER_NET}" "$@" >/dev/null
    DOCKER_CONTAINERS+=("${cname}")
  }

  start_net_container "openmsp-pg-dev-$$" \
    --network-alias openmsp-pg-dev \
    -e POSTGRES_DB=openmsp_core \
    -e POSTGRES_PASSWORD="${PG_SUPER_PW}" \
    pgvector/pgvector:pg17 \
    postgres -c wal_level=logical -c max_replication_slots=8 -c max_wal_senders=8

  start_net_container "openmsp-nats-$$" \
    --network-alias openmsp-nats \
    nats:2.10.24-alpine -js

  start_net_container "openmsp-openbao-$$" \
    --network-alias openmsp-openbao \
    --user 100:1000 \
    -e BAO_DEV_ROOT_TOKEN_ID="${BAO_TOK}" \
    quay.io/openbao/openbao:2.1.0 \
    server -dev -dev-listen-address=0.0.0.0:8200

  start_net_container "openmsp-neo4j-$$" \
    --network-alias openmsp-neo4j-projector-0.openmsp-neo4j-projector \
    -e "NEO4J_AUTH=neo4j/${NEO_PW}" \
    -e NEO4J_server_memory_heap_initial__size=128m \
    -e NEO4J_server_memory_heap_max__size=256m \
    -e NEO4J_server_memory_pagecache_size=64m \
    neo4j:5.26-community

  cat > "${SEAWEED_TMP_DIR}/s3.json" <<EOF
{"identities":[{"name":"openmsp-s3","credentials":[{"accessKey":"${S3_AK}","secretKey":"${S3_SK}"}],"actions":["Admin","Read","List","Tagging","Write"]}]}
EOF
  chmod 0644 "${SEAWEED_TMP_DIR}/s3.json"

  # Provision ephemeral X.509 CA + :8443 server cert + worker-ts SPIFFE X.509-SVID (zero static worker PSKs!)
  TLS_DIR="${SEAWEED_TMP_DIR}/tls"
  mkdir -p "${TLS_DIR}/server" "${TLS_DIR}/worker"
  chmod 0755 "${TLS_DIR}" "${TLS_DIR}/server" "${TLS_DIR}/worker"
  openssl ecparam -name prime256v1 -genkey -noout -out "${TLS_DIR}/ca.key"
  openssl req -x509 -new -key "${TLS_DIR}/ca.key" -days 2 -subj "/CN=openmsp-smoke-internal-ca" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "${TLS_DIR}/ca.crt" >/dev/null 2>&1
  openssl ecparam -name prime256v1 -genkey -noout -out "${TLS_DIR}/server/tls.key"
  openssl req -new -key "${TLS_DIR}/server/tls.key" -subj "/CN=openmsp-control-plane" -out "${TLS_DIR}/server.csr" >/dev/null 2>&1
  cat > "${TLS_DIR}/server.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:openmsp-control-plane,DNS:localhost,IP:127.0.0.1
EOF
  openssl x509 -req -in "${TLS_DIR}/server.csr" -CA "${TLS_DIR}/ca.crt" -CAkey "${TLS_DIR}/ca.key" -CAcreateserial \
    -days 2 -extfile "${TLS_DIR}/server.ext" -out "${TLS_DIR}/server/tls.crt" >/dev/null 2>&1
  cp "${TLS_DIR}/ca.crt" "${TLS_DIR}/server/ca.crt"

  openssl ecparam -name prime256v1 -genkey -noout -out "${TLS_DIR}/worker/tls.key"
  openssl req -new -key "${TLS_DIR}/worker/tls.key" -subj "/CN=openmsp-worker-ts" -out "${TLS_DIR}/worker.csr" >/dev/null 2>&1
  cat > "${TLS_DIR}/worker.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=URI:spiffe://openmsp.local/ns/${NAMESPACE}/sa/openmsp-worker-ts
EOF
  openssl x509 -req -in "${TLS_DIR}/worker.csr" -CA "${TLS_DIR}/ca.crt" -CAkey "${TLS_DIR}/ca.key" -CAcreateserial \
    -days 2 -extfile "${TLS_DIR}/worker.ext" -out "${TLS_DIR}/worker/tls.crt" >/dev/null 2>&1
  cp "${TLS_DIR}/ca.crt" "${TLS_DIR}/worker/ca.crt"
  chmod 0644 "${TLS_DIR}/server/"* "${TLS_DIR}/worker/"*

  start_net_container "openmsp-seaweedfs-$$" \
    --network-alias openmsp-seaweedfs \
    --user 65532:65532 \
    --read-only \
    --tmpfs /data:rw,uid=65532,gid=65532 \
    --tmpfs /tmp:rw,uid=65532,gid=65532 \
    -v "${SEAWEED_TMP_DIR}/s3.json:/var/run/seaweedfs/s3.json:ro" \
    chrislusf/seaweedfs:3.80 \
    server -dir=/data -ip=0.0.0.0 -s3 -s3.port=8333 -s3.config=/var/run/seaweedfs/s3.json

  echo "Waiting for PostgreSQL 17 & Neo4j 5.26 readiness..."
  for _ in $(seq 1 60); do
    if docker exec "openmsp-pg-dev-$$" pg_isready -U postgres -d openmsp_core >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done

  echo "Running SpiceDB Postgres schema migration initContainer check (spicedb migrate head)..."
  docker run --rm --network "${DOCKER_NET}" \
    --user 65532:65532 --read-only --tmpfs /tmp \
    -e SPICEDB_DATASTORE_ENGINE=postgres \
    -e "PGPASSWORD=${PG_SUPER_PW}" \
    -e "SPICEDB_DATASTORE_CONN_URI=postgres://postgres@openmsp-pg-dev:5432/openmsp_core?sslmode=disable" \
    authzed/spicedb:v1.39.1 migrate head --skip-release-check=true >/dev/null

  start_net_container "openmsp-spicedb-$$" \
    --network-alias openmsp-spicedb \
    --user 65532:65532 --read-only --tmpfs /tmp \
    -e SPICEDB_DATASTORE_ENGINE=postgres \
    -e "PGPASSWORD=${PG_SUPER_PW}" \
    -e "SPICEDB_DATASTORE_CONN_URI=postgres://postgres@openmsp-pg-dev:5432/openmsp_core?sslmode=disable" \
    -e "SPICEDB_GRPC_PRESHARED_KEY=${SPICE_PSK}" \
    authzed/spicedb:v1.39.1 serve --skip-release-check=true

  start_net_container "openmsp-temporal-$$" \
    --network-alias openmsp-temporal \
    -e DB=postgres12 \
    -e DB_PORT=5432 \
    -e POSTGRES_USER=postgres \
    -e "POSTGRES_PWD=${PG_SUPER_PW}" \
    -e POSTGRES_SEEDS=openmsp-pg-dev \
    -e DEFAULT_NAMESPACE=openmsp-system \
    temporalio/auto-setup:1.26.2

  for _ in $(seq 1 120); do
    if docker exec "openmsp-neo4j-$$" cypher-shell -u neo4j -p "${NEO_PW}" "RETURN 1;" >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done

  echo "=== 5. ${SMOKE_BACKEND_LABEL} Executing built openmsp-bootstrap:${IMAGE_TAG} with Helm-rendered env & args (--user 65532:65532 --read-only) ==="
  mapfile -t BOOTSTRAP_ARGS < "${BOOTSTRAP_ARGS_FILE}"
  docker run --rm --network "${DOCKER_NET}" \
    --user 65532:65532 --read-only --tmpfs /tmp \
    --env-file "${BOOTSTRAP_ENV_FILE}" \
    "${REGISTRY}/openmsp-bootstrap:${IMAGE_TAG}" \
    "${BOOTSTRAP_ARGS[@]}"

  echo "=== 6. ${SMOKE_BACKEND_LABEL} Launching built openmsp-control-plane:${IMAGE_TAG}, openmsp-worker-ts:${IMAGE_TAG} (:8443 SPIFFE mTLS), and openmsp-web:${IMAGE_TAG} with Helm-rendered envs ==="
  allocate_unique_smoke_ports
  start_net_container "openmsp-control-plane-$$" \
    --network-alias openmsp-control-plane \
    --user 65532:65532 --read-only --tmpfs /tmp \
    -p "127.0.0.1:${CP_PORT}:8080" \
    -p "127.0.0.1:${METRICS_PORT}:9090" \
    -v "${TLS_DIR}/server:/var/run/secrets/openmsp-internal-tls:ro" \
    --env-file "${CP_ENV_FILE}" \
    "${REGISTRY}/openmsp-control-plane:${IMAGE_TAG}"

  start_net_container "openmsp-worker-ts-$$" \
    --network-alias openmsp-worker-ts \
    --user 65532:65532 --read-only --tmpfs /tmp \
    -p "127.0.0.1:${WORKER_HEALTH_PORT}:8081" \
    -v "${TLS_DIR}/worker:/var/run/secrets/openmsp-worker-spiffe:ro" \
    --env-file "${WORKER_ENV_FILE}" \
    "${REGISTRY}/openmsp-worker-ts:${IMAGE_TAG}"

  start_net_container "openmsp-web-$$" \
    --network-alias openmsp-web \
    --user 101:101 --read-only \
    --tmpfs /tmp:rw,uid=101,gid=101 \
    --tmpfs /var/cache/nginx:rw,uid=101,gid=101 \
    --tmpfs /var/run:rw,uid=101,gid=101 \
    -p "127.0.0.1:${WEB_PORT}:8080" \
    "${REGISTRY}/openmsp-web:${IMAGE_TAG}"

  # Verify openmsp-edge-worker:${IMAGE_TAG} entrypoint loads cleanly under --user 65532:65532 --read-only
  docker run --rm --user 65532:65532 --read-only --tmpfs /tmp \
    --entrypoint node "${REGISTRY}/openmsp-edge-worker:${IMAGE_TAG}" \
    -e "import('/app/dist/index.js').then(() => process.exit(0))"
fi

echo "=== 7. ${SMOKE_BACKEND_LABEL} Verifying live Control-Plane (:8080), Isolated Metrics (:9090), Worker-TS (:8081), SCIM 2.0, On-Call, TMF v5 & Web (:80) ==="
wait_http_ok "http://127.0.0.1:${CP_PORT}/livez" "Control-Plane /livez"
wait_http_ok "http://127.0.0.1:${CP_PORT}/readyz" "Control-Plane /readyz"
wait_http_ok "http://127.0.0.1:${WORKER_HEALTH_PORT}/readyz" "Worker-TS /readyz (Temporal openmsp-system connected)"
wait_http_ok "http://127.0.0.1:${WEB_PORT}/healthz" "Web Nginx /healthz"

AUTH_CFG="$(curl -fsS "http://127.0.0.1:${CP_PORT}/auth/config")"
echo "${AUTH_CFG}" | jq -e '.profile == "k3d-dev" and .dev_token_endpoint_enabled == true' >/dev/null

# Negative isolation check: Prometheus /metrics MUST NOT be exposed on public :8080!
PUBLIC_METRICS_CODE="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${CP_PORT}/metrics")"
if [[ "${PUBLIC_METRICS_CODE}" != "404" ]]; then
  echo "Expected 404 on public :8080/metrics (isolated strictly to :9090), got ${PUBLIC_METRICS_CODE}" >&2
  exit 1
fi

METRICS_BODY="$(curl -fsS "http://127.0.0.1:${METRICS_PORT}/metrics")"
for metric in \
  "openmsp_rpc_requests_total" \
  "openmsp_wal_relay_lag_bytes" \
  "openmsp_neo4j_projector_lag_seq" \
  "openmsp_sla_active_breaches" \
  "openmsp_worm_unanchored_entries" \
  "openmsp_oncall_active_pages"; do
  if ! grep -q "${metric}" <<<"${METRICS_BODY}"; then
    echo "Missing expected Prometheus metric ${metric} on :9090/metrics" >&2
    exit 1
  fi
done

# Verify nonzero seeded Prometheus fleet gauges on :9090/metrics (D15 regression gate)
for gauge in \
  "openmsp_tenants_total" \
  "openmsp_work_items_total" \
  "openmsp_alarms_total"; do
  gauge_val="$(awk -v m="${gauge}" '$1 == m { print $2; exit }' <<<"${METRICS_BODY}")"
  if [[ -z "${gauge_val}" ]] || ! awk -v v="${gauge_val}" 'BEGIN { exit !(v + 0 > 0) }'; then
    echo "Expected nonzero seeded Prometheus fleet gauge ${gauge} > 0 on :9090/metrics, got '${gauge_val}'" >&2
    exit 1
  fi
done
if grep -q '^openmsp_metrics_scrape_errors_total ' <<<"${METRICS_BODY}"; then
  scrape_errs="$(awk '$1 == "openmsp_metrics_scrape_errors_total" { print $2; exit }' <<<"${METRICS_BODY}")"
  if ! awk -v v="${scrape_errs}" 'BEGIN { exit !(v + 0 == 0) }'; then
    echo "Expected openmsp_metrics_scrape_errors_total == 0 on healthy stack, got '${scrape_errs}'" >&2
    exit 1
  fi
fi

# Mint signed dev JWT for MSP Lead SRE Astrid
DEV_JWT="$(curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/auth/dev/token" \
  -H "Content-Type: application/json" \
  -d '{"actor_id":"e416eb9b-6c54-598b-9f1a-4144b94a17be","role":"msp_lead"}' | jq -r '.access_token')"
if [[ -z "${DEV_JWT}" || "${DEV_JWT}" == "null" ]]; then
  echo "Failed to mint signed dev JWT from live Control Plane" >&2
  exit 1
fi

# ConnectRPC PartyService.ListAuthorizedTenants
TENANTS_JSON="$(curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/openmsp.v1.PartyService/ListAuthorizedTenants" \
  -H "Authorization: Bearer ${DEV_JWT}" \
  -H "Content-Type: application/json" \
  -d '{}')"
FJORD_ID="$(echo "${TENANTS_JSON}" | jq -r '.tenants[0].id')"
if [[ -z "${FJORD_ID}" || "${FJORD_ID}" == "null" ]]; then
  echo "Expected seeded tenant from live Postgres + SpiceDB cluster, got: ${TENANTS_JSON}" >&2
  exit 1
fi

# SCIM 2.0 ServiceProviderConfig, root /scim/v2 JSON 404 via Nginx, & canonical SCIM group-to-role mapping
UNAUTH_SCIM_CODE="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${CP_PORT}/scim/v2/ServiceProviderConfig")"
if [[ "${UNAUTH_SCIM_CODE}" != "401" ]]; then
  echo "Expected 401 on unauthenticated /scim/v2/ServiceProviderConfig, got ${UNAUTH_SCIM_CODE}" >&2
  exit 1
fi
SCIM_RUN="scim-$(date +%s)-$$-${RANDOM}"
SCIM_REPLY="$(curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/openmsp.v1.PartyService/CreateScimToken" \
  -H "Authorization: Bearer ${DEV_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"idempotencyKey\":\"${SCIM_RUN}-issue\",\"tenantId\":\"${FJORD_ID}\",\"description\":\"k3d smoke SCIM token\",\"ttlSeconds\":\"600\"}")"
SCIM_TOKEN="$(jq -r '.plaintextBearerToken // empty' <<<"${SCIM_REPLY}")"
SCIM_TOKEN_ID="$(jq -r '.tokenId // empty' <<<"${SCIM_REPLY}")"
unset SCIM_REPLY
if [[ -z "${SCIM_TOKEN}" || -z "${SCIM_TOKEN_ID}" ]]; then
  echo "Failed to mint SCIM 2.0 bearer token via PartyService/CreateScimToken" >&2
  exit 1
fi
curl -fsS "http://127.0.0.1:${CP_PORT}/scim/v2/ServiceProviderConfig" \
  -H "Authorization: Bearer ${SCIM_TOKEN}" | jq -e '.patch.supported == true' >/dev/null
curl -fsS "http://127.0.0.1:${WEB_PORT}/scim/v2/ServiceProviderConfig" \
  -H "Authorization: Bearer ${SCIM_TOKEN}" | jq -e '.patch.supported == true' >/dev/null
SCIM_ROOT_BODY="$(curl -fsS "http://127.0.0.1:${WEB_PORT}/scim/v2" -H "Authorization: Bearer ${SCIM_TOKEN}")"
echo "${SCIM_ROOT_BODY}" | jq -e '.schemas[0] == "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig" and .patch.supported == true' >/dev/null
SCIM_404_BODY="$(curl -s "http://127.0.0.1:${WEB_PORT}/scim/v2/UnknownResource" -H "Authorization: Bearer ${SCIM_TOKEN}")"
echo "${SCIM_404_BODY}" | jq -e '.schemas[0] == "urn:ietf:params:scim:api:messages:2.0:Error" and .status == "404"' >/dev/null

SCIM_GROUP_ID="$(curl -fsS "http://127.0.0.1:${WEB_PORT}/scim/v2/Groups" \
  -H "Authorization: Bearer ${SCIM_TOKEN}" -H "Content-Type: application/scim+json" \
  -d "{\"externalId\":\"${SCIM_RUN}-team\",\"displayName\":\"Smoke Requesters\"}" | jq -er '.id')"
SCIM_MAPPING_ID="$(curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/openmsp.v1.PartyService/UpsertScimGroupRoleMapping" \
  -H "Authorization: Bearer ${DEV_JWT}" -H "Content-Type: application/json" \
  -d "{\"tenantId\":\"${FJORD_ID}\",\"idempotencyKey\":\"${SCIM_RUN}-map\",\"groupId\":\"${SCIM_GROUP_ID}\",\"spicedbRelation\":\"client_requester\"}" \
  | jq -er --arg group "${SCIM_GROUP_ID}" '.mapping | select(.groupId == $group and .spicedbRelation == "client_requester") | .id')"
curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/openmsp.v1.PartyService/ListScimGroupRoleMappings" \
  -H "Authorization: Bearer ${DEV_JWT}" -H "Content-Type: application/json" \
  -d "{\"tenantId\":\"${FJORD_ID}\"}" \
  | jq -e --arg group "${SCIM_GROUP_ID}" --arg mapping "${SCIM_MAPPING_ID}" \
     'any(.groups[]; .id == $group) and any(.mappings[]; .id == $mapping and .groupId == $group)' >/dev/null
curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/openmsp.v1.PartyService/DeleteScimGroupRoleMapping" \
  -H "Authorization: Bearer ${DEV_JWT}" -H "Content-Type: application/json" \
  -d "{\"tenantId\":\"${FJORD_ID}\",\"idempotencyKey\":\"${SCIM_RUN}-unmap\",\"mappingId\":\"${SCIM_MAPPING_ID}\"}" \
  | jq -e '.auditSeal != null' >/dev/null
curl -fsS -X DELETE "http://127.0.0.1:${WEB_PORT}/scim/v2/Groups/${SCIM_GROUP_ID}" \
  -H "Authorization: Bearer ${SCIM_TOKEN}" >/dev/null

curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/openmsp.v1.PartyService/RevokeScimToken" \
  -H "Authorization: Bearer ${DEV_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"idempotencyKey\":\"${SCIM_RUN}-revoke\",\"tenantId\":\"${FJORD_ID}\",\"tokenId\":\"${SCIM_TOKEN_ID}\"}" \
  | jq -e '.auditSeal != null' >/dev/null
REVOKED_CODE="$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:${WEB_PORT}/scim/v2/ServiceProviderConfig" \
  -H "Authorization: Bearer ${SCIM_TOKEN}")"
unset SCIM_TOKEN
if [[ "${REVOKED_CODE}" != "401" ]]; then
  echo "Expected 401 after revoking the SCIM token, got ${REVOKED_CODE}" >&2
  exit 1
fi

# Live On-Call Team resolution + UpsertOnCallSchedule
curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/openmsp.v1.PartyService/UpsertTeam" \
  -H "Authorization: Bearer ${DEV_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"tenantId\":\"${FJORD_ID}\",\"idempotencyKey\":\"${SCIM_RUN}-oncall\",\"slug\":\"smoke-oncall-sre\",\"displayName\":\"Smoke On-Call SRE\"}" >/dev/null
TEAMS_JSON="$(curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/openmsp.v1.PartyService/ListTeams" \
  -H "Authorization: Bearer ${DEV_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"tenantId\":\"${FJORD_ID}\"}")"
SMOKE_TEAM_ID="$(echo "${TEAMS_JSON}" | jq -er '.teams[] | select(.slug == "smoke-oncall-sre") | .id')"
if [[ -z "${SMOKE_TEAM_ID}" || "${SMOKE_TEAM_ID}" == "null" ]]; then
  echo "Expected at least one team for tenant ${FJORD_ID}, got: ${TEAMS_JSON}" >&2
  exit 1
fi
curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/openmsp.v1.OperationsService/UpsertOnCallSchedule" \
  -H "Authorization: Bearer ${DEV_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"tenantId\":\"${FJORD_ID}\",\"teamId\":\"${SMOKE_TEAM_ID}\",\"name\":\"Smoke Primary Rotation ${SCIM_RUN}\",\"idempotencyKey\":\"${SCIM_RUN}-rotation\",\"ianaTimezone\":\"Europe/Oslo\",\"layers\":[{\"name\":\"Primary\",\"rotationIntervalHours\":24,\"handoffHourLocal\":9,\"participantPseudonymIds\":[\"e416eb9b-6c54-598b-9f1a-4144b94a17be\"]}]}" \
  | jq -e '.schedule.teamId == "'"${SMOKE_TEAM_ID}"'"' >/dev/null

# TMF621 TroubleTicket v5 & OpenBao-HMAC-signed TMF635 Usage Management v5
curl -fsS "http://127.0.0.1:${CP_PORT}/tmf-api/troubleTicket/v5/troubleTicket" \
  -H "Authorization: Bearer ${DEV_JWT}" | jq -e 'type == "array"' >/dev/null

USAGE_HEADERS="$(mktemp)"
issue_usage() {
  curl -fsS -D "${USAGE_HEADERS}" -X POST "http://127.0.0.1:${CP_PORT}/tmf-api/usageManagement/v5/usage" \
    -H "Authorization: Bearer ${DEV_JWT}" \
    -H "Idempotency-Key: smoke-usage-december" \
    -H "Content-Type: application/json" \
    -d "{\"tenantId\":\"${FJORD_ID}\",\"billingPeriod\":\"2026-12\"}"
}
USAGE_JSON="$(issue_usage)"
USAGE_ID="$(jq -er 'select(.["@type"] == "Usage" and .status == "rated") | .id' <<<"${USAGE_JSON}")"
grep -qi "^X-OpenMSP-Transit-HMAC:" "${USAGE_HEADERS}"
issue_usage | jq -e --arg id "${USAGE_ID}" '.id == $id' >/dev/null
curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/openmsp.v1.CatalogService/VerifyUsageStatementSignature" \
  -H "Authorization: Bearer ${DEV_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"tenantId\":\"${FJORD_ID}\",\"statementId\":\"${USAGE_ID}\"}" \
  | jq -e --arg id "${USAGE_ID}" '.signatureValid and .jcsDigestValid and
       .statement.id == $id and .computedJcsSha256 == .statement.jcsStatementSha256 and
       .statement.statementSchema == "openmsp.tmf635.usage_statement.v2"' >/dev/null
rm -f "${USAGE_HEADERS}"

# Web SPA index + ADR 0009 Content-Security-Policy header
WEB_HEADERS="$(mktemp)"
curl -fsS -D "${WEB_HEADERS}" "http://127.0.0.1:${WEB_PORT}/on-call" >/dev/null
grep -qi "^Content-Security-Policy:" "${WEB_HEADERS}"
rm -f "${WEB_HEADERS}"

if [[ "${USE_REAL_K3D}" -eq 1 ]]; then
  echo "=== [K3D-CLUSTER] OpenMSP v${IMAGE_TAG} live k3d + Helm cluster smoke PASSED ==="
else
  echo "=== [DOCKER-FALLBACK] OpenMSP v${IMAGE_TAG} Helm-rendered container smoke PASSED (Kubernetes k3d cluster test SKIPPED: /proc/sys/kernel/keys unavailable) ==="
fi
