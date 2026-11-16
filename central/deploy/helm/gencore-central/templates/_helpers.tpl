{{- define "gc.name" -}}{{ .Release.Name }}-gencore-central{{- end -}}
{{- define "gc.labels" -}}
app.kubernetes.io/name: gencore-central
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}
{{- define "gc.selector" -}}
app.kubernetes.io/name: gencore-central
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
