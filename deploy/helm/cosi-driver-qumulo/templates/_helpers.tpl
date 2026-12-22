{{- define "cosi-driver-qumulo.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "cosi-driver-qumulo.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "cosi-driver-qumulo.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "cosi-driver-qumulo.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- required "serviceAccount.name is required when serviceAccount.create=false" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "cosi-driver-qumulo.selectorLabels" -}}
app.kubernetes.io/name: {{ include "cosi-driver-qumulo.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "cosi-driver-qumulo.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "cosi-driver-qumulo.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "cosi-driver-qumulo.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository .Values.image.tag -}}
{{- end -}}
{{- end -}}

{{- define "cosi-driver-qumulo.csiName" -}}
{{- $prefix := include "cosi-driver-qumulo.fullname" . | trunc 59 | trimSuffix "-" -}}
{{- printf "%s-csi" $prefix -}}
{{- end -}}

{{- define "cosi-driver-qumulo.csiControllerName" -}}
{{- $prefix := include "cosi-driver-qumulo.fullname" . | trunc 48 | trimSuffix "-" -}}
{{- printf "%s-csi-controller" $prefix -}}
{{- end -}}

{{- define "cosi-driver-qumulo.csiNodeName" -}}
{{- $prefix := include "cosi-driver-qumulo.fullname" . | trunc 54 | trimSuffix "-" -}}
{{- printf "%s-csi-node" $prefix -}}
{{- end -}}

{{- define "cosi-driver-qumulo.csiProvisionerName" -}}
{{- $prefix := include "cosi-driver-qumulo.fullname" . | trunc 47 | trimSuffix "-" -}}
{{- printf "%s-csi-provisioner" $prefix -}}
{{- end -}}

{{- /* Dedicated bounded name for the snapshotter ClusterRole/Binding.
Never append "-snapshotter" to csiProvisionerName: that helper is already
63 chars at the limit, so a 63-char fullnameOverride rendered 75-char
RBAC names. "-snapshotter" is 12 chars, so the prefix is capped at 51
and the result is always <=63 and a valid DNS1123 subdomain. */ -}}
{{- define "cosi-driver-qumulo.csiSnapshotterName" -}}
{{- $prefix := include "cosi-driver-qumulo.fullname" . | trunc 51 | trimSuffix "-" -}}
{{- printf "%s-snapshotter" $prefix -}}
{{- end -}}

{{- define "cosi-driver-qumulo.csiLeaderElectionName" -}}
{{- $prefix := include "cosi-driver-qumulo.fullname" . | trunc 43 | trimSuffix "-" -}}
{{- printf "%s-csi-leader-election" $prefix -}}
{{- end -}}

{{- define "cosi-driver-qumulo.csiSelectorLabels" -}}
app.kubernetes.io/name: {{ include "cosi-driver-qumulo.csiName" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "cosi-driver-qumulo.csiControllerServiceAccountName" -}}
{{- if .Values.csi.serviceAccount.create -}}
{{- default (include "cosi-driver-qumulo.csiControllerName" .) .Values.csi.serviceAccount.controllerName -}}
{{- else -}}
{{- required "csi.serviceAccount.controllerName is required when csi.serviceAccount.create=false" .Values.csi.serviceAccount.controllerName -}}
{{- end -}}
{{- end -}}

{{- define "cosi-driver-qumulo.csiNodeServiceAccountName" -}}
{{- if .Values.csi.serviceAccount.create -}}
{{- default (include "cosi-driver-qumulo.csiNodeName" .) .Values.csi.serviceAccount.nodeName -}}
{{- else -}}
{{- required "csi.serviceAccount.nodeName is required when csi.serviceAccount.create=false" .Values.csi.serviceAccount.nodeName -}}
{{- end -}}
{{- end -}}

{{- /* CSI uses its own Secret by default (qumulo-csi-creds), never the COSI
Secret: the two readers disagree on token+password overlap, so a shared
Secret makes rotation unpredictable. Set csi.existingSecret only as an
explicit transition step. */ -}}
{{- define "cosi-driver-qumulo.csiCredentialsSecret" -}}
{{- default "qumulo-csi-creds" .Values.csi.existingSecret -}}
{{- end -}}

{{/*
CSI runtime image: alpine + mount helpers, published beside the COSI image
with a "-csi" tag suffix. Override with csi.image / csi.imageDigest.
*/}}
{{- define "cosi-driver-qumulo.csiImage" -}}
{{- if and .Values.csi.image .Values.csi.imageDigest -}}
{{- /* Explicit repository/digest pair for the CSI image. */ -}}
{{- printf "%s@%s" .Values.csi.image .Values.csi.imageDigest -}}
{{- else if .Values.csi.imageDigest -}}
{{- /* Digest against the chart image repository (the "-csi" tag default
does not apply to digest references). */ -}}
{{- printf "%s@%s" .Values.image.repository .Values.csi.imageDigest -}}
{{- else if .Values.csi.image -}}
{{- .Values.csi.image -}}
{{- else -}}
{{- printf "%s:%s-csi" .Values.image.repository .Values.image.tag -}}
{{- end -}}
{{- end -}}

{{- /* OpenShift restricted-v2 compatibility: API discovery is sufficient to
select namespace-assigned IDs and does not require permission to read SCCs.
The explicit force switch supports disconnected/offline renders. */ -}}
{{- define "cosi-driver-qumulo.openShift" -}}
{{- if or .Values.openshift.force (and .Values.openshift.autoDetect (.Capabilities.APIVersions.Has "security.openshift.io/v1")) -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- /* Omit the hard-pinned UID/GID/fsGroup 65532 from COSI and CSI controller
pods on OpenShift (or when explicitly requested) so SCC admission can inject
the namespace-assigned identity. */ -}}
{{- define "cosi-driver-qumulo.omitFixedIDs" -}}
{{- if or .Values.podSecurity.omitFixedIDs .Values.podSecurity.omitRunAs .Values.csi.openshift.omitFixedIDs (eq (include "cosi-driver-qumulo.openShift" .) "true") -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "cosi-driver-qumulo.cosiStateClaimName" -}}
{{- $prefix := include "cosi-driver-qumulo.fullname" . | trunc 49 | trimSuffix "-" -}}
{{- printf "%s-cosi-state" $prefix -}}
{{- end -}}

{{- define "cosi-driver-qumulo.csiStateClaimName" -}}
{{- $prefix := include "cosi-driver-qumulo.fullname" . | trunc 48 | trimSuffix "-" -}}
{{- printf "%s-csi-state" $prefix -}}
{{- end -}}

{{- define "cosi-driver-qumulo.csiTrustedArraysName" -}}
{{- $prefix := include "cosi-driver-qumulo.fullname" . | trunc 44 | trimSuffix "-" -}}
{{- printf "%s-csi-trusted-arrays" $prefix -}}
{{- end -}}

{{- /* REST authority as host:port in one comparable spelling: lowercase, without
scheme, trailing slash or IPv6 brackets. A port inside the endpoint wins over
restPort, as it does in the driver. */ -}}
{{- define "cosi-driver-qumulo.arrayAuthority" -}}
{{- $host := .endpoint | lower | trimPrefix "https://" | trimSuffix "/" -}}
{{- $port := .restPort | default "8000" -}}
{{- if regexMatch "^([^:]+|\\[[^]]+\\]):[0-9]+$" $host -}}
{{- $port = regexFind "[0-9]+$" $host -}}
{{- $host = regexReplaceAll ":[0-9]+$" $host "" -}}
{{- end -}}
{{- printf "%s:%s" (trimAll "[]" $host | trimSuffix ".") $port -}}
{{- end -}}

{{- /* Multi-array settings the CSI binary refuses at startup, or can never
become ready with. Included by both workloads and by the registry ConfigMap, so
the message does not depend on which template Helm happens to render first. */ -}}
{{- define "cosi-driver-qumulo.validateMultiArray" -}}
{{- if .Values.csi.enterprise.multiArray.enabled -}}
{{- $arrays := .Values.csi.enterprise.multiArray.trustedArrays -}}
{{- if .Values.csi.allowUnverifiedNodeHandles -}}
{{- fail "csi.enterprise.multiArray.enabled cannot be combined with csi.allowUnverifiedNodeHandles: multi-array nodes require verified handles and trusted array/tenant policy" -}}
{{- end -}}
{{- if not $arrays -}}
{{- fail "csi.enterprise.multiArray.enabled=true requires at least one entry in csi.enterprise.multiArray.trustedArrays (arrayID, endpoint, dataServers, tenants): the CSI controller and node refuse to start without a trusted array registry" -}}
{{- end -}}
{{- if .Values.csi.floatingIPs -}}
{{- fail "csi.floatingIPs requires single-array mode: with csi.enterprise.multiArray.enabled=true, list the floating addresses in each trusted array's dataServers instead" -}}
{{- end -}}
{{- $endpoint := include "cosi-driver-qumulo.arrayAuthority" (dict "endpoint" .Values.qumulo.endpoint "restPort" .Values.qumulo.restPort) -}}
{{- $listed := false -}}
{{- range $arrays -}}
{{- if and $.Values.csi.snapshots.enabled (has "*" .tenants) -}}
{{- fail (printf "csi.snapshots.enabled=true requires explicit tenants for trusted array %q: a snapshot ID holds only a digest of its tenant, which the wildcard \"*\" cannot be matched against" .arrayID) -}}
{{- end -}}
{{- if eq $endpoint (include "cosi-driver-qumulo.arrayAuthority" (dict "endpoint" .endpoint "restPort" .restPort)) -}}
{{- $listed = true -}}
{{- end -}}
{{- end -}}
{{- if not $listed -}}
{{- fail (printf "csi.enterprise.multiArray.trustedArrays must include the array at qumulo.endpoint (%s): the CSI controller checks that array for readiness and never becomes ready without it" $endpoint) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* Controller-only verify-only key files, in the same stable order as the
Secret list used for their mounts. */ -}}
{{- define "cosi-driver-qumulo.handleVerificationKeyFiles" -}}
{{- $paths := list -}}
{{- range $index, $secret := .Values.csi.handleVerificationKeySecrets -}}
{{- $paths = append $paths (printf "/etc/qumulo/handle-verification-keys/%d/key" $index) -}}
{{- end -}}
{{- join "," $paths -}}
{{- end -}}

{{- /* Rendered only when a component tracing opt-in is enabled. */ -}}
{{- define "cosi-driver-qumulo.telemetryEnv" -}}
{{- with .Values.telemetry.otlpEndpoint }}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ . | quote }}
{{- end }}
{{- with .Values.telemetry.otlpTracesEndpoint }}
- name: OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
  value: {{ . | quote }}
{{- end }}
{{- with .Values.telemetry.otlpHeaders }}
- name: OTEL_EXPORTER_OTLP_HEADERS
  value: {{ . | quote }}
{{- end }}
{{- with .Values.telemetry.otlpTimeout }}
- name: OTEL_EXPORTER_OTLP_TIMEOUT
  value: {{ . | quote }}
{{- end }}
{{- with .Values.telemetry.serviceName }}
- name: OTEL_SERVICE_NAME
  value: {{ . | quote }}
{{- end }}
{{- end -}}

{{- /* REST resilience is shared by both controller connection paths. */ -}}
{{- define "cosi-driver-qumulo.restResilienceEnv" -}}
{{- if .Values.qumulo.rest.cache.enabled }}
- name: QUMULO_REST_ENABLE_CACHE
  value: "true"
- name: QUMULO_REST_CACHE_TTL
  value: {{ .Values.qumulo.rest.cache.ttl | quote }}
{{- end }}
{{- if .Values.qumulo.rest.breaker.enabled }}
- name: QUMULO_REST_ENABLE_BREAKER
  value: "true"
{{- end }}
{{- if .Values.qumulo.rest.admission.enabled }}
- name: QUMULO_REST_ENABLE_ADMISSION
  value: "true"
{{- end }}
{{- end -}}

{{- /* v0.2.2 objectstorage-sidecar elects a Lease named
sanitize(driverName + "/cosi") in the pod namespace. Mirror that sanitize()
so the driver can share the same single Lease. */ -}}
{{- define "cosi-driver-qumulo.sidecarLeaseName" -}}
{{- $raw := printf "%s/cosi" .Values.driverName -}}
{{- $san := regexReplaceAll "[^a-zA-Z0-9-]" $raw "-" | lower -}}
{{- if hasSuffix "-" $san -}}
{{- $san = printf "%sX" $san -}}
{{- end -}}
{{- $san -}}
{{- end -}}
