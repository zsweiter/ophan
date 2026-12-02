{{- define "ophan.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ophan.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "ophan.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "ophan.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "ophan.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ophan.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "ophan.master" -}}
master "{{ include "ophan.fullname" . }}" {
    workers  = "{{ .Values.master.workers }}"
    includes = "/etc/ophan/gateways/*.conf"

    logging {
        format = "{{ .Values.master.log.format }}"
        level  = "{{ .Values.master.log.level }}"
        output = "stderr"
        {{- if .Values.master.log.accessLog }}
        access_log { output = "stdout" }
        {{- end }}
    }

    admin {
        listen  = "0.0.0.0:{{ .Values.master.admin.port }}"
        metrics = "{{ .Values.master.admin.metricsPath }}"
        health  = "{{ .Values.master.admin.healthPath }}"
    }

    shutdown {
        drain_delay = "{{ .Values.master.shutdown.drainDelay }}"
        timeout     = "{{ .Values.master.shutdown.timeout }}"
    }

    reload {
        {{- if eq (toString .Values.master.reloadWatch) "false" }}
        watch = false
        {{- else }}
        watch = "{{ .Values.master.reloadWatch }}"
        {{- end }}
    }
    {{- if .Values.master.tracing.enabled }}

    tracing {
        propagate = [{{ range $i, $p := .Values.master.tracing.propagate }}{{ if $i }}, {{ end }}"{{ $p }}"{{ end }}]
        {{- if .Values.master.tracing.otlp.endpoint }}
        otlp {
            endpoint = "{{ .Values.master.tracing.otlp.endpoint }}"
            sample   = {{ .Values.master.tracing.otlp.sample }}
        }
        {{- end }}
    }
    {{- end }}
}
{{- end }}
