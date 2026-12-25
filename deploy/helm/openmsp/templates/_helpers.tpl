{{/*
Single-source value helpers supporting canonical values.yaml paths plus shorthand aliases.
*/}}
{{- define "openmsp.edgeGatewayEnabled" -}}
{{- $val := .Values.controlPlane.edgeGateway.enabled -}}
{{- if hasKey .Values "edgeGateway" -}}
  {{- $eg := index .Values "edgeGateway" -}}
  {{- if and (kindIs "map" $eg) (hasKey $eg "enabled") (not (kindIs "invalid" (index $eg "enabled"))) -}}
    {{- $val = index $eg "enabled" -}}
  {{- end -}}
{{- end -}}
{{- if $val -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "openmsp.edgeGatewayPort" -}}
{{- $val := .Values.controlPlane.edgeGateway.port -}}
{{- if hasKey .Values "edgeGateway" -}}
  {{- $eg := index .Values "edgeGateway" -}}
  {{- if and (kindIs "map" $eg) (hasKey $eg "port") (not (kindIs "invalid" (index $eg "port"))) -}}
    {{- $val = index $eg "port" -}}
  {{- end -}}
{{- end -}}
{{- printf "%d" (int64 $val) -}}
{{- end -}}

{{- define "openmsp.edgeGatewayUrl" -}}
{{- if .Values.edgeWorker.edgeGatewayUrl -}}
{{- .Values.edgeWorker.edgeGatewayUrl -}}
{{- else -}}
{{- printf "https://openmsp-edge-gateway:%s" (include "openmsp.edgeGatewayPort" .) -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.tmfFacadeEnabled" -}}
{{- $val := .Values.controlPlane.tmfFacade.enabled -}}
{{- if hasKey .Values "tmfFacade" -}}
  {{- $tf := index .Values "tmfFacade" -}}
  {{- if and (kindIs "map" $tf) (hasKey $tf "enabled") (not (kindIs "invalid" (index $tf "enabled"))) -}}
    {{- $val = index $tf "enabled" -}}
  {{- end -}}
{{- end -}}
{{- if $val -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "openmsp.bootstrapSeedDemoRaw" -}}
{{- $val := .Values.bootstrapJob.seedDemo -}}
{{- if hasKey .Values "bootstrap" -}}
  {{- $bs := index .Values "bootstrap" -}}
  {{- if and (kindIs "map" $bs) (hasKey $bs "seedDemo") (not (kindIs "invalid" (index $bs "seedDemo"))) -}}
    {{- $val = index $bs "seedDemo" -}}
  {{- end -}}
{{- end -}}
{{- if kindIs "invalid" $val -}}
  {{- "" -}}
{{- else if $val -}}
  {{- "true" -}}
{{- else -}}
  {{- "false" -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.bootstrapSeedDemo" -}}
{{- $raw := include "openmsp.bootstrapSeedDemoRaw" . -}}
{{- if eq .Values.global.profile "production-ha" -}}
  {{- "false" -}}
{{- else if eq $raw "" -}}
  {{- "true" -}}
{{- else -}}
  {{- $raw -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.otelSamplingRatio" -}}
{{- $val := .Values.global.telemetry.samplingRatio -}}
{{- if hasKey .Values "telemetry" -}}
  {{- $t := index .Values "telemetry" -}}
  {{- if and (kindIs "map" $t) (hasKey $t "otlp") -}}
    {{- $otlp := index $t "otlp" -}}
    {{- if and (kindIs "map" $otlp) (hasKey $otlp "samplingRatio") (not (kindIs "invalid" (index $otlp "samplingRatio"))) -}}
      {{- $val = index $otlp "samplingRatio" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- printf "%g" (float64 $val) -}}
{{- end -}}

{{- define "openmsp.k8sConnectorEnabled" -}}
{{- $connectors := .Values.workerTs.connectors -}}
{{- if or (hasKey .Values "connectors") (omit $connectors "gitops") (omit $connectors.gitops "kubernetes") -}}
  {{- fail "Only workerTs.connectors.gitops.kubernetes is supported. Configure other connectors through tenant bindings." -}}
{{- end -}}
{{- if not (kindIs "bool" $connectors.gitops.kubernetes) -}}
  {{- fail "workerTs.connectors.gitops.kubernetes must be a boolean" -}}
{{- end -}}
{{- $connectors.gitops.kubernetes -}}
{{- end -}}

{{- define "openmsp.deployBundledZitadel" -}}
{{- if and (eq .Values.global.iam.mode "bundled-zitadel") .Values.zitadel.deployInCluster -}}true{{- end -}}
{{- end -}}

{{- define "openmsp.zitadelRedirectUris" -}}
{{- if .Values.bootstrapJob.zitadelBootstrap.redirectUris -}}
{{- .Values.bootstrapJob.zitadelBootstrap.redirectUris -}}
{{- else if .Values.bootstrapJob.zitadelBootstrap.publicOrigin -}}
{{- printf "%s/auth/callback" (trimSuffix "/" .Values.bootstrapJob.zitadelBootstrap.publicOrigin) -}}
{{- end -}}
{{- end -}}

{{- define "openmsp.zitadelPostLogoutUris" -}}
{{- if .Values.bootstrapJob.zitadelBootstrap.postLogoutUris -}}
{{- .Values.bootstrapJob.zitadelBootstrap.postLogoutUris -}}
{{- else if .Values.bootstrapJob.zitadelBootstrap.publicOrigin -}}
{{- printf "%s/" (trimSuffix "/" .Values.bootstrapJob.zitadelBootstrap.publicOrigin) -}}
{{- end -}}
{{- end -}}

{{/*
Validate global.profile and mandatory production-ha secret & topology bindings strictly!
*/}}
{{- define "openmsp.validateProfile" -}}
{{- range $key := list "id" "rootTenantId" -}}
{{- $value := index $.Values.bootstrapJob.initialProvider $key -}}
{{- if and $value (not (regexMatch "(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$" (toString $value))) -}}
{{- fail (printf "bootstrapJob.initialProvider.%s must be a UUID" $key) -}}
{{- end -}}
{{- end -}}
{{- if .Values.openbao.autoInit.enabled -}}
{{- fail "openbao.autoInit.enabled is unsupported. Initialize pod 0 under operator custody, store the recovery shares and supply a scoped openbao-token before enabling bootstrap." -}}
{{- end -}}
{{- $edgeEnabled := eq (include "openmsp.edgeGatewayEnabled" .) "true" -}}
{{- $edgePort := int64 (include "openmsp.edgeGatewayPort" .) -}}
{{- $deployZitadel := eq (include "openmsp.deployBundledZitadel" .) "true" -}}
{{- $seedDemoRaw := include "openmsp.bootstrapSeedDemoRaw" . -}}
{{- $samplingRatio := float64 (include "openmsp.otelSamplingRatio" .) -}}
{{- if not (or (eq .Values.global.profile "k3d-dev") (eq .Values.global.profile "production-ha")) -}}
{{- fail (printf "Invalid global.profile %q: must be either \"k3d-dev\" or \"production-ha\"" .Values.global.profile) -}}
{{- end -}}
{{- if not (or (eq .Values.global.iam.mode "bundled-zitadel") (eq .Values.global.iam.mode "external-oda-canvas")) -}}
{{- fail (printf "Invalid global.iam.mode %q: must be \"bundled-zitadel\" or \"external-oda-canvas\"" .Values.global.iam.mode) -}}
{{- end -}}
{{- if ne .Values.controlPlane.opa.mode "embedded" -}}
{{- fail (printf "Unsupported controlPlane.opa.mode %q: OpenMSP v1.0.1 supports only \"embedded\"" .Values.controlPlane.opa.mode) -}}
{{- end -}}
{{- if or (lt $samplingRatio 0.0) (gt $samplingRatio 1.0) -}}
{{- fail (printf "Invalid OTel samplingRatio %v: must be within [0, 1]" $samplingRatio) -}}
{{- end -}}
{{- if le (int64 .Values.objectStore.maxAttachmentBytes) 0 -}}
{{- fail "objectStore.maxAttachmentBytes must be a positive integer" -}}
{{- end -}}
{{- if le (int64 .Values.embeddings.dimensions) 0 -}}
{{- fail "embeddings.dimensions must be a positive integer" -}}
{{- end -}}
{{- if and $edgeEnabled (or (le $edgePort 0) (gt $edgePort 65535)) -}}
{{- fail (printf "Invalid edgeGateway.port %d: must be in range 1..65535" $edgePort) -}}
{{- end -}}
{{- if not (kindIs "invalid" .Values.bootstrapJob.ttlSecondsAfterFinished) -}}
{{- if lt (int64 .Values.bootstrapJob.ttlSecondsAfterFinished) 0 -}}
{{- fail "bootstrapJob.ttlSecondsAfterFinished must be >= 0 or null" -}}
{{- end -}}
{{- end -}}
{{- if eq .Values.global.iam.mode "external-oda-canvas" -}}
{{- if or (not .Values.global.iam.externalIssuerUrl) (not .Values.global.iam.jwksUrl) -}}
{{- fail "global.iam.mode=external-oda-canvas requires both global.iam.externalIssuerUrl and global.iam.jwksUrl" -}}
{{- end -}}
{{- end -}}
{{- if .Values.edgeWorker.enabled -}}
{{- if and (not $edgeEnabled) (not .Values.edgeWorker.edgeGatewayUrl) -}}
{{- fail "edgeWorker.enabled=true with controlPlane.edgeGateway.enabled=false requires an explicit edgeWorker.edgeGatewayUrl" -}}
{{- end -}}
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
{{- if eq $seedDemoRaw "true" -}}
{{- fail "production-ha profile forbids bootstrapJob.seedDemo=true (refusing to seed demo customer data in production)" -}}
{{- end -}}
{{- if and (eq .Values.global.iam.mode "bundled-zitadel") (not .Values.zitadel.deployInCluster) -}}
{{- if or (not .Values.global.iam.externalIssuerUrl) (not .Values.global.iam.jwksUrl) -}}
{{- fail "production-ha profile with global.iam.mode=bundled-zitadel and zitadel.deployInCluster=false requires both global.iam.externalIssuerUrl and global.iam.jwksUrl" -}}
{{- end -}}
{{- if or (not (hasPrefix "https://" (lower .Values.global.iam.externalIssuerUrl))) (not (hasPrefix "https://" (lower .Values.global.iam.jwksUrl))) -}}
{{- fail "production-ha profile with zitadel.deployInCluster=false requires https:// global.iam.externalIssuerUrl and global.iam.jwksUrl" -}}
{{- end -}}
{{- end -}}
{{- if and (eq .Values.global.iam.mode "external-oda-canvas") (or (not (hasPrefix "https://" (lower .Values.global.iam.externalIssuerUrl))) (not (hasPrefix "https://" (lower .Values.global.iam.jwksUrl)))) -}}
{{- fail "production-ha profile with global.iam.mode=external-oda-canvas requires https:// externalIssuerUrl and jwksUrl" -}}
{{- end -}}
{{- if and $edgeEnabled (not .Values.secrets.edgeMtlsSecretName) -}}
{{- fail "production-ha profile with controlPlane.edgeGateway.enabled=true requires secrets.edgeMtlsSecretName (SPIRE / cert-manager SPIFFE TLS Secret)" -}}
{{- end -}}
{{- if and (not .Values.internalTls.certManager.enabled) (not .Values.secrets.internalTlsSecretName) -}}
{{- fail "production-ha profile with internalTls.certManager.enabled=false requires secrets.internalTlsSecretName (ca.crt, tls.crt, tls.key)" -}}
{{- end -}}
{{- if and (not .Values.internalTls.certManager.enabled) (not .Values.secrets.workerSpiffeSecretName) -}}
{{- fail "production-ha profile with internalTls.certManager.enabled=false requires secrets.workerSpiffeSecretName (URI SAN spiffe://<domain>/ns/<ns>/sa/openmsp-worker-ts)" -}}
{{- end -}}
{{- if .Values.openbao.deployInCluster -}}
{{- $baoMode := .Values.openbao.autoUnseal.productionMode -}}
{{- if not (has $baoMode (list "transit" "awskms" "gcpckms" "azurekeyvault" "cloud-kms" "manual")) -}}
{{- fail (printf "Invalid openbao.autoUnseal.productionMode %q: must be one of transit, awskms, gcpckms, azurekeyvault, manual" $baoMode) -}}
{{- end -}}
{{- if eq $baoMode "awskms" -}}
{{- if or (not .Values.openbao.autoUnseal.awskms.region) (not .Values.openbao.autoUnseal.awskms.kmsKeyId) -}}
{{- fail "openbao.autoUnseal.productionMode=awskms requires openbao.autoUnseal.awskms.region and openbao.autoUnseal.awskms.kmsKeyId" -}}
{{- end -}}
{{- end -}}
{{- if eq $baoMode "gcpckms" -}}
{{- if or (not .Values.openbao.autoUnseal.gcpckms.project) (not .Values.openbao.autoUnseal.gcpckms.region) (not .Values.openbao.autoUnseal.gcpckms.keyRing) (not .Values.openbao.autoUnseal.gcpckms.cryptoKey) -}}
{{- fail "openbao.autoUnseal.productionMode=gcpckms requires project, region, keyRing, and cryptoKey under openbao.autoUnseal.gcpckms" -}}
{{- end -}}
{{- end -}}
{{- if eq $baoMode "azurekeyvault" -}}
{{- if or (not .Values.openbao.autoUnseal.azurekeyvault.vaultName) (not .Values.openbao.autoUnseal.azurekeyvault.keyName) -}}
{{- fail "openbao.autoUnseal.productionMode=azurekeyvault requires vaultName and keyName under openbao.autoUnseal.azurekeyvault" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.bootstrapJob.enabled -}}
{{- if not .Values.postgresql.cloudNativePg.enableCoreSuperuserAccess -}}
{{- fail "production-ha profile with bootstrapJob.enabled=true requires postgresql.cloudNativePg.enableCoreSuperuserAccess=true for initial NOBYPASSRLS DDL bootstrap" -}}
{{- end -}}
{{- if or (not .Values.bootstrapJob.initialProvider.slug) (not .Values.bootstrapJob.initialProvider.name) (not .Values.bootstrapJob.initialProvider.adminSubjectId) -}}
{{- fail "production-ha profile with bootstrapJob.enabled=true requires bootstrapJob.initialProvider.{slug,name,adminSubjectId}" -}}
{{- end -}}
{{- if ne .Values.bootstrapJob.zitadelBootstrap.adminPatSecretKey "" -}}
{{- $zAdminUrl := coalesce .Values.bootstrapJob.zitadelBootstrap.adminUrl (ternary (printf "https://auth.%s" .Values.global.domain) "" $deployZitadel) -}}
{{- if or (not $zAdminUrl) (not (hasPrefix "https://" (lower $zAdminUrl))) -}}
{{- fail "production-ha profile with bootstrapJob.zitadelBootstrap.adminPatSecretKey requires an https:// bootstrapJob.zitadelBootstrap.adminUrl (or zitadel.deployInCluster=true)" -}}
{{- end -}}
{{- $zRedirects := include "openmsp.zitadelRedirectUris" . -}}
{{- $zPostLogout := include "openmsp.zitadelPostLogoutUris" . -}}
{{- if or (not $zRedirects) (not $zPostLogout) -}}
{{- fail "production-ha profile with bootstrapJob.zitadelBootstrap.adminPatSecretKey requires both bootstrapJob.zitadelBootstrap.redirectUris and bootstrapJob.zitadelBootstrap.postLogoutUris (or an https:// bootstrapJob.zitadelBootstrap.publicOrigin)" -}}
{{- end -}}
{{- range $u := splitList "," $zRedirects -}}
{{- $trimmed := trim $u -}}
{{- if and $trimmed (not (hasPrefix "https://" (lower $trimmed))) -}}
{{- fail (printf "production-ha profile requires https:// on every bootstrapJob.zitadelBootstrap.redirectUris entry (got %q)" $trimmed) -}}
{{- end -}}
{{- end -}}
{{- range $u := splitList "," $zPostLogout -}}
{{- $trimmed := trim $u -}}
{{- if and $trimmed (not (hasPrefix "https://" (lower $trimmed))) -}}
{{- fail (printf "production-ha profile requires https:// on every bootstrapJob.zitadelBootstrap.postLogoutUris entry (got %q)" $trimmed) -}}
{{- end -}}
{{- end -}}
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
