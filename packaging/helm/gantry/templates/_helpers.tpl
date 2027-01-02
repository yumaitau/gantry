{{- define "gantry.name" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "gantry.selector" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "gantry.labels" -}}
{{ include "gantry.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "gantry.serviceAccount" -}}
{{- if .Values.serviceAccount.create -}}
{{- .Values.serviceAccount.name | default (include "gantry.name" .) -}}
{{- else -}}
{{- .Values.serviceAccount.name | default "default" -}}
{{- end -}}
{{- end -}}

{{- define "gantry.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{/* Summarizes who may connect to a service according to networkPolicy.
     Takes a dict with "enabled" (.Values.networkPolicy.enabled) and "peers" (a NetworkPolicyPeer list).
     Outputs:
       - "policy_disabled": networkPolicy.enabled is false (no NetworkPolicy is rendered)
       - "open": peer list is empty (allows every client that can reach the cluster network)
       - "unrestricted_rule": at least one peer (or split-universe CIDR pair) matches an entire
         address family (/0 CIDR even with except, 0.0.0.0/1 + 128.0.0.0/1, ::/1 + 8000::/1) or
         selects every namespace in the cluster (empty namespaceSelector, even when combined with a
         podSelector because any namespace can self-label pods, or a tautological
         kubernetes.io/metadata.name Exists selector).
         Note: podSelector: {} alone without namespaceSelector matches only pods in Gantry's own
         namespace, so it is treated as a namespace-local NetworkPolicy rule rather than cluster-wide.
       - "network_policy": non-empty peer rules are configured without an obvious cluster-wide
         wildcard (enforcement still requires a CNI that enforces NetworkPolicy). The rule count is
         intentionally omitted here so adding or removing allowed peers updates only the
         NetworkPolicy without restarting the single-replica StatefulSet pod. */}}
{{- define "gantry.peerPolicy" -}}
{{- if not .enabled -}}
policy_disabled
{{- else -}}
{{- $peers := .peers | default (list) -}}
{{- if eq (len $peers) 0 -}}
open
{{- else -}}
{{- $unrestricted := false -}}
{{- $hasV4Low := false -}}
{{- $hasV4High := false -}}
{{- $hasV6Low := false -}}
{{- $hasV6High := false -}}
{{- range $peer := $peers -}}
  {{- if kindIs "map" $peer -}}
    {{- if and (hasKey $peer "ipBlock") (kindIs "map" (get $peer "ipBlock")) -}}
      {{- $cidr := get (get $peer "ipBlock") "cidr" | default "" | toString | trim | lower -}}
      {{- if regexMatch "/0+$" $cidr -}}
        {{- $unrestricted = true -}}
      {{- end -}}
      {{- /* Half of all addresses. The first bit says which half, however the address is written. */ -}}
      {{- if regexMatch "/0*1$" $cidr -}}
        {{- if contains ":" $cidr -}}
          {{- if regexMatch "^[89a-f][0-9a-f]{3}:" $cidr -}}
            {{- $hasV6High = true -}}
          {{- else -}}
            {{- $hasV6Low = true -}}
          {{- end -}}
        {{- else if ge (regexFind "^[0-9]+" $cidr | atoi) 128 -}}
          {{- $hasV4High = true -}}
        {{- else -}}
          {{- $hasV4Low = true -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
    {{- if and (hasKey $peer "namespaceSelector") (kindIs "map" (get $peer "namespaceSelector")) -}}
      {{- $ns := get $peer "namespaceSelector" -}}
      {{- $nsLabels := 0 -}}
      {{- if and (hasKey $ns "matchLabels") (kindIs "map" (get $ns "matchLabels")) -}}
        {{- $nsLabels = len (get $ns "matchLabels") -}}
      {{- end -}}
      {{- $nsExprs := 0 -}}
      {{- $nsAllExists := false -}}
      {{- if and (hasKey $ns "matchExpressions") (kindIs "slice" (get $ns "matchExpressions")) -}}
        {{- $exprList := get $ns "matchExpressions" -}}
        {{- $nsExprs = len $exprList -}}
        {{- if eq $nsExprs 1 -}}
          {{- $first := index $exprList 0 -}}
          {{- if and (kindIs "map" $first) (eq (get $first "key" | default "" | toString) "kubernetes.io/metadata.name") (eq (get $first "operator" | default "" | toString) "Exists") -}}
            {{- $nsAllExists = true -}}
          {{- end -}}
        {{- end -}}
      {{- end -}}
      {{- if and (eq $nsLabels 0) (or (eq $nsExprs 0) $nsAllExists) -}}
        {{- $unrestricted = true -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if or $unrestricted (and $hasV4Low $hasV4High) (and $hasV6Low $hasV6High) -}}
unrestricted_rule
{{- else -}}
network_policy
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* What the chart sets itself, as a dictionary in YAML. */}}
{{- define "gantry.ownSettings" -}}
GANTRY_BIND: "0.0.0.0:8080"
GANTRY_HTTP_PEER_POLICY: {{ include "gantry.peerPolicy" (dict "enabled" .Values.networkPolicy.enabled "peers" .Values.networkPolicy.from) | quote }}
{{/* Below the volume, not on it: Kubernetes may change the permissions of everything on a volume
     whose top folder does not look as it left it, and disks have a lost+found there. */}}
GANTRY_DATA_DIR: /data/gantry
{{- if .Values.publicUrl }}
GANTRY_PUBLIC_URL: {{ .Values.publicUrl | quote }}
{{- if hasPrefix "https://" .Values.publicUrl }}
GANTRY_COOKIE_SECURE: "true"
{{- end }}
{{- end }}
{{- if .Values.tls.existingSecret }}
GANTRY_TLS_CERT: /etc/gantry/tls/tls.crt
GANTRY_TLS_KEY: /etc/gantry/tls/tls.key
{{- end }}
{{- if .Values.keys.existingSecret }}
{{- if .Values.keys.masterKey }}
GANTRY_ENCRYPT_AT_REST: "true"
GANTRY_MASTER_KEY_FILE: /etc/gantry/keys/master.key
{{- end }}
{{- if .Values.keys.signingKey }}
GANTRY_SIGNING_KEY_FILE: /etc/gantry/keys/signing.pem
{{- end }}
{{- end }}
{{- if .Values.icap.enabled }}
GANTRY_ICAP_BIND: "0.0.0.0:1344"
GANTRY_ICAP_PEER_POLICY: {{ include "gantry.peerPolicy" (dict "enabled" .Values.networkPolicy.enabled "peers" .Values.networkPolicy.icapFrom) | quote }}
{{- else }}
{{/* An installation can have GANTRY_ICAP_BIND or GANTRY_SMTP_BIND in existingSecret, which the chart cannot see. Such a
     gateway goes on working, and without a policy from here Gantry reports it as open on the network. */}}
GANTRY_ICAP_PEER_POLICY: ""
{{- end }}
{{- if .Values.smtp.enabled }}
GANTRY_SMTP_BIND: "0.0.0.0:2525"
GANTRY_SMTP_PEER_POLICY: {{ include "gantry.peerPolicy" (dict "enabled" .Values.networkPolicy.enabled "peers" .Values.networkPolicy.smtpFrom) | quote }}
{{- else }}
GANTRY_SMTP_PEER_POLICY: ""
{{- end }}
{{- if .Values.backup.enabled }}
GANTRY_BACKUP_DIR: /backups/gantry
GANTRY_BACKUP_EVERY_HOURS: {{ .Values.backup.everyHours | int | quote }}
GANTRY_BACKUP_KEEP: {{ .Values.backup.keep | int | quote }}
{{- end }}
{{- end -}}

{{/* Stops the installation if the values contradict each other or would leak a password. */}}
{{- define "gantry.check" -}}
{{- if not .Values.existingSecret -}}
{{- fail "existingSecret is missing. Make a Secret with GANTRY_ADMIN_PASSWORD, and give its name: see docs/KUBERNETES.md" -}}
{{- end -}}
{{- $own := include "gantry.ownSettings" . | fromYaml -}}
{{- range $name, $value := .Values.settings -}}
{{- if eq $name "GANTRY_ICAP_BIND" -}}
{{- fail "settings.GANTRY_ICAP_BIND: the chart sets this itself. Use icap.enabled instead. Gantry then listens on port 1344" -}}
{{- else if eq $name "GANTRY_SMTP_BIND" -}}
{{- fail "settings.GANTRY_SMTP_BIND: the chart sets this itself. Use smtp.enabled instead. Gantry then listens on port 2525" -}}
{{- end -}}
{{- if or (hasKey $own $name) (has $name (list "GANTRY_HTTP_PEER_POLICY" "GANTRY_ICAP_PEER_POLICY" "GANTRY_SMTP_PEER_POLICY")) -}}
{{- fail (printf "settings.%s: the chart sets this itself. Use the value of the chart instead" $name) -}}
{{- end -}}
{{- if regexMatch "(PASSWORD|SECRET|TOKEN|API_?KEY|MASTER_KEY|KEY_PEM|WEBHOOK_URL)$|^GANTRY_(MFT|OIDC)_" $name -}}
{{- fail (printf "settings.%s: put it into the Secret %s, because Helm stores the settings readable" $name $.Values.existingSecret) -}}
{{- end -}}
{{- if regexMatch "://[^/?#]*:[^/?#]*@" (toString $value) -}}
{{- fail (printf "settings.%s has a password in it: put it into the Secret %s" $name $.Values.existingSecret) -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey .Values.settings "GANTRY_ENCRYPT_AT_REST") (ne (get .Values.settings "GANTRY_ENCRYPT_AT_REST" | toString | lower) "false") -}}
{{- fail "settings.GANTRY_ENCRYPT_AT_REST: use keys.existingSecret instead. Otherwise the only master key is on the volume with the data, and is lost with it" -}}
{{- end -}}
{{- if and .Values.smtp.enabled (not (hasKey .Values.settings "GANTRY_SMTP_UPSTREAM")) -}}
{{- fail "smtp.enabled needs settings.GANTRY_SMTP_UPSTREAM, the mail server that gets the checked mail" -}}
{{- end -}}
{{- if and .Values.smtp.enabled (not (hasKey .Values.settings "GANTRY_SMTP_ALLOWED_DOMAINS")) -}}
{{- fail "smtp.enabled needs settings.GANTRY_SMTP_ALLOWED_DOMAINS, your mail domains such as agency.gov.au. Without them Gantry would pass on mail to anybody" -}}
{{- end -}}
{{- if and .Values.ingress.enabled (not .Values.publicUrl) -}}
{{- fail "ingress.enabled needs publicUrl, such as https://gantry.agency.gov.au" -}}
{{- end -}}
{{- end -}}
