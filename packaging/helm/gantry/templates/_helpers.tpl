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

{{/* What the chart sets itself, as a dictionary in YAML. */}}
{{- define "gantry.ownSettings" -}}
GANTRY_BIND: "0.0.0.0:8080"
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
{{- end }}
{{- if .Values.smtp.enabled }}
GANTRY_SMTP_BIND: "0.0.0.0:2525"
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
{{- if hasKey $own $name -}}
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
