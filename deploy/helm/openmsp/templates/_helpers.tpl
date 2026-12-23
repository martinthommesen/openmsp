{{/*
Validate global.profile and mandatory production-ha secret bindings strictly!
*/}}
{{- define "openmsp.validateProfile" -}}
{{- if not (or (eq .Values.global.profile "k3d-dev") (eq .Values.global.profile "production-ha")) -}}
{{- fail (printf "Invalid global.profile %q: must be either \"k3d-dev\" or \"production-ha\"" .Values.global.profile) -}}
{{- end -}}
{{- if not (or (eq .Values.global.iam.mode "bundled-zitadel") (eq .Values.global.iam.mode "external-oda-canvas")) -}}
{{- fail (printf "Invalid global.iam.mode %q: must be \"bundled-zitadel\" or \"external-oda-canvas\"" .Values.global.iam.mode) -}}
{{- end -}}
{{- if eq .Values.global.iam.mode "external-oda-canvas" -}}
{{- if or (not .Values.global.iam.externalIssuerUrl) (not .Values.global.iam.jwksUrl) -}}
{{- fail "global.iam.mode=external-oda-canvas requires both global.iam.externalIssuerUrl and global.iam.jwksUrl" -}}
{{- end -}}
{{- end -}}
{{- if .Values.edgeWorker.enabled -}}
{{- if not .Values.edgeWorker.spiffeSecretName -}}
{{- fail "edgeWorker.enabled=true requires edgeWorker.spiffeSecretName (customer-zone client SPIFFE SVID Secret; refusing to fall back to Control-Plane server TLS key)" -}}
{{- end -}}
{{- if and .Values.secrets.edgeMtlsSecretName (eq .Values.edgeWorker.spiffeSecretName .Values.secrets.edgeMtlsSecretName) -}}
{{- fail "edgeWorker.spiffeSecretName MUST NOT equal secrets.edgeMtlsSecretName (never mount Control-Plane server TLS private key into edge-worker)" -}}
{{- end -}}
{{- if .Values.edgeWorker.inClusterKubernetesAccess.enabled -}}
{{- if not .Values.edgeWorker.inClusterKubernetesAccess.targetNamespaces -}}
{{- fail "edgeWorker.inClusterKubernetesAccess.enabled=true requires at least one workload namespace in edgeWorker.inClusterKubernetesAccess.targetNamespaces" -}}
{{- end -}}
{{- range $tns := .Values.edgeWorker.inClusterKubernetesAccess.targetNamespaces -}}
{{- if or (eq $tns "kube-system") (eq $tns "kube-public") (eq $tns "kube-node-lease") (eq $tns $.Release.Namespace) -}}
{{- fail (printf "edgeWorker.inClusterKubernetesAccess.targetNamespaces cannot grant remediation RBAC in protected namespace %q" $tns) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if eq .Values.global.profile "production-ha" -}}
{{- if not .Values.secrets.existingSecretName -}}
{{- fail "production-ha profile requires secrets.existingSecretName to be set (refusing to render k3d-dev default credentials)" -}}
{{- end -}}
{{- if and (eq .Values.global.iam.mode "external-oda-canvas") (or (not (hasPrefix "https://" (lower .Values.global.iam.externalIssuerUrl))) (not (hasPrefix "https://" (lower .Values.global.iam.jwksUrl)))) -}}
{{- fail "production-ha profile with global.iam.mode=external-oda-canvas requires https:// externalIssuerUrl and jwksUrl" -}}
{{- end -}}
{{- if and .Values.controlPlane.edgeGateway.enabled (not .Values.secrets.edgeMtlsSecretName) -}}
{{- fail "production-ha profile with controlPlane.edgeGateway.enabled=true requires secrets.edgeMtlsSecretName (SPIRE / cert-manager SPIFFE TLS Secret)" -}}
{{- end -}}
{{- if and (not .Values.internalTls.certManager.enabled) (not .Values.secrets.internalTlsSecretName) -}}
{{- fail "production-ha profile with internalTls.certManager.enabled=false requires secrets.internalTlsSecretName (ca.crt, tls.crt, tls.key)" -}}
{{- end -}}
{{- if and (not .Values.internalTls.certManager.enabled) (not .Values.secrets.workerSpiffeSecretName) -}}
{{- fail "production-ha profile with internalTls.certManager.enabled=false requires secrets.workerSpiffeSecretName (URI SAN spiffe://<domain>/ns/<ns>/sa/openmsp-worker-ts)" -}}
{{- end -}}
{{- if .Values.bootstrapJob.enabled -}}
{{- if not .Values.postgresql.cloudNativePg.enableCoreSuperuserAccess -}}
{{- fail "production-ha profile with bootstrapJob.enabled=true requires postgresql.cloudNativePg.enableCoreSuperuserAccess=true for initial NOBYPASSRLS DDL bootstrap" -}}
{{- end -}}
{{- if or (not .Values.bootstrapJob.initialProvider.slug) (not .Values.bootstrapJob.initialProvider.name) (not .Values.bootstrapJob.initialProvider.adminSubjectId) -}}
{{- fail "production-ha profile with bootstrapJob.enabled=true requires bootstrapJob.initialProvider.{slug,name,adminSubjectId}" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.edgeWorker.enabled (not .Values.edgeWorker.capabilityEd25519PublicKey) -}}
{{- fail "production-ha profile with edgeWorker.enabled=true requires edgeWorker.capabilityEd25519PublicKey (refusing unpinned TOFU in production)" -}}
{{- end -}}
{{- if and (not .Values.objectStore.deploySeaweedFsInCluster) (not .Values.objectStore.externalS3Endpoint) -}}
{{- fail "production-ha profile with objectStore.deploySeaweedFsInCluster=false requires objectStore.externalS3Endpoint (S3 Object Lock WORM endpoint)" -}}
{{- end -}}
{{- if and .Values.objectStore.externalS3Endpoint (not (hasPrefix "https://" (lower .Values.objectStore.externalS3Endpoint))) -}}
{{- fail "production-ha profile requires objectStore.externalS3Endpoint to use https://" -}}
{{- end -}}
{{- if and .Values.objectStore.publicS3Endpoint (not (hasPrefix "https://" (lower .Values.objectStore.publicS3Endpoint))) -}}
{{- fail "production-ha profile requires objectStore.publicS3Endpoint to use https://" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.s3InternalEndpoint" -}}
{{- coalesce .Values.objectStore.externalS3Endpoint (ternary "https://openmsp-seaweedfs:8334" "http://openmsp-seaweedfs:8333" (eq .Values.global.profile "production-ha")) -}}
{{- end -}}

{{- define "openmsp.s3PublicEndpoint" -}}
{{- if .Values.objectStore.publicS3Endpoint -}}
{{- .Values.objectStore.publicS3Endpoint -}}
{{- else if .Values.objectStore.externalS3Endpoint -}}
{{- .Values.objectStore.externalS3Endpoint -}}
{{- else if eq .Values.global.profile "production-ha" -}}
{{- printf "https://s3.%s" .Values.global.domain -}}
{{- else -}}
{{- printf "http://s3.%s" .Values.global.domain -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.image" -}}
{{- printf "%s/%s:%s" .registry .image.name .image.tag -}}
{{- end -}}

{{- define "openmsp.secretName" -}}
{{- if .Values.secrets.existingSecretName -}}
{{- .Values.secrets.existingSecretName -}}
{{- else -}}
{{- printf "%s-platform-secrets" .Release.Name -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.internalTlsSecretName" -}}
{{- if .Values.secrets.internalTlsSecretName -}}
{{- .Values.secrets.internalTlsSecretName -}}
{{- else -}}
{{- "openmsp-internal-tls" -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.workerSpiffeSecretName" -}}
{{- if .Values.secrets.workerSpiffeSecretName -}}
{{- .Values.secrets.workerSpiffeSecretName -}}
{{- else -}}
{{- "openmsp-worker-spiffe-tls" -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.pgCoreHost" -}}
{{- if eq .Values.global.profile "production-ha" -}}
{{- ternary "openmsp-pg-core-pooler" "openmsp-pg-core-rw" .Values.postgresql.cloudNativePg.pgBouncerEnabled -}}
{{- else -}}
{{- "openmsp-pg-dev" -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.pgPlatformHost" -}}
{{- if eq .Values.global.profile "production-ha" -}}
{{- ternary "openmsp-pg-platform-pooler" "openmsp-pg-platform-rw" .Values.postgresql.cloudNativePg.pgBouncerEnabled -}}
{{- else -}}
{{- "openmsp-pg-dev" -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "openmsp.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop:
    - ALL
{{- end -}}
