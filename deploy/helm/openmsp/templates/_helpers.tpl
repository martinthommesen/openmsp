{{/*
Validate global.profile strictly so typos never silently fall back to k3d-dev!
*/}}
{{- define "openmsp.validateProfile" -}}
{{- if not (or (eq .Values.global.profile "k3d-dev") (eq .Values.global.profile "production-ha")) -}}
{{- fail (printf "Invalid global.profile %q: must be either \"k3d-dev\" or \"production-ha\"" .Values.global.profile) -}}
{{- end -}}
{{- if not (or (eq .Values.global.iam.mode "bundled-zitadel") (eq .Values.global.iam.mode "external-oda-canvas")) -}}
{{- fail (printf "Invalid global.iam.mode %q: must be \"bundled-zitadel\" or \"external-oda-canvas\"" .Values.global.iam.mode) -}}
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
