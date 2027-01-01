package api

import (
	"encoding/json"
	"net/http"

	"github.com/gencore/ngfw/central/internal/alerting"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/openapi"
)

// ChannelInput creates or replaces an alert channel.
type ChannelInput struct {
	Name    string          `json:"name" jsonschema:"required"`
	Kind    string          `json:"kind" jsonschema:"required,enum=webhook,enum=email,enum=syslog"`
	Config  json.RawMessage `json:"config" jsonschema:"required"`
	Secret  *string         `json:"secret,omitempty" jsonschema:"description=Webhook HMAC key or SMTP password; write-only; empty string removes it"`
	Enabled *bool           `json:"enabled,omitempty"`
}

// RuleInput creates or replaces an alert rule.
type RuleInput struct {
	Name       string          `json:"name" jsonschema:"required"`
	Kind       string          `json:"kind" jsonschema:"required,enum=device_offline,enum=config_failed,enum=config_drift,enum=cert_expiring,enum=license_expiring,enum=ipdr_case_due,enum=ids_alerts,enum=audit_denied,enum=local_override,enum=telemetry_query,enum=telemetry_anomaly"`
	Params     json.RawMessage `json:"params,omitempty"`
	GroupID    *string         `json:"group_id,omitempty"`
	Severity   string          `json:"severity,omitempty" jsonschema:"enum=critical,enum=warning,enum=info"`
	ChannelIDs []string        `json:"channel_ids,omitempty"`
	Enabled    *bool           `json:"enabled,omitempty"`
}

func (s *Server) saveChannel(r *http.Request, id string) (any, error) {
	var in ChannelInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if len(in.Config) == 0 {
		in.Config = json.RawMessage(`{}`)
	}
	if err := alerting.ValidateChannel(in.Kind, in.Config); err != nil {
		return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "%v", err)
	}
	c := store.AlertChannel{Name: in.Name, Kind: in.Kind, Config: in.Config, Enabled: in.Enabled == nil || *in.Enabled}
	if id == "" {
		created, err := s.b.SaveChannel(r.Context(), "", c, nil)
		if err != nil || in.Secret == nil {
			return created, err
		}
		id = created.ID
	}
	var sealed *string
	if in.Secret != nil {
		v := ""
		if *in.Secret != "" {
			if s.box == nil {
				return nil, errf(http.StatusServiceUnavailable, "secrets.unavailable", "the secrets key is not configured")
			}
			var err error
			if v, err = s.box.Seal(*in.Secret, id); err != nil {
				return nil, err
			}
		}
		sealed = &v
	}
	return s.b.SaveChannel(r.Context(), id, c, sealed)
}

func (s *Server) saveRule(r *http.Request, id string) (any, error) {
	var in RuleInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	p, err := alerting.ParseParams(in.Kind, in.Params)
	if err != nil {
		return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "%v", err)
	}
	params, _ := json.Marshal(p)
	if in.Severity == "" {
		in.Severity = "warning"
	}
	if in.GroupID != nil && !reUUID.MatchString(*in.GroupID) {
		return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "group_id must be a UUID")
	}
	channels, err := s.b.ListChannels(r.Context())
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, c := range channels {
		known[c.ID] = true
	}
	for _, c := range in.ChannelIDs {
		if !known[c] {
			return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "unknown channel %s", c)
		}
	}
	return s.b.SaveRule(r.Context(), id, store.AlertRule{Name: in.Name, Kind: in.Kind, Params: params, GroupID: in.GroupID, Severity: in.Severity,
		ChannelIDs: in.ChannelIDs, Enabled: in.Enabled == nil || *in.Enabled})
}

func (s *Server) alertRoutes() []Route {
	byID := func(fn func(*http.Request, string) (any, error)) func(http.ResponseWriter, *http.Request) (any, error) {
		return func(w http.ResponseWriter, r *http.Request) (any, error) {
			id, err := pathID(r)
			if err != nil {
				return nil, err
			}
			return fn(r, id)
		}
	}
	return []Route{
		{Method: "GET", Path: "/api/v1/alerts", ID: "alerts.active", Tag: "alerting", Summary: "Currently firing alerts", MinRole: RoleAuditor, Response: []store.Firing{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ActiveAlerts(r.Context()) }},
		{Method: "GET", Path: "/api/v1/alerts/events", ID: "alerts.events", Tag: "alerting", Summary: "Notification history, newest first", MinRole: RoleAuditor, Response: []store.AlertEvent{},
			Params: []openapi.Param{{Name: "limit", In: "query", Schema: map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}}},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				limit, err := queryInt(r, "limit")
				if err != nil {
					return nil, err
				}
				return s.b.ListAlertEvents(r.Context(), int(limit))
			}},
		{Method: "GET", Path: "/api/v1/alert-rules", ID: "alert_rules.list", Tag: "alerting", Summary: "List alert rules", MinRole: RoleAuditor, Response: []store.AlertRule{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ListRules(r.Context()) }},
		{Method: "POST", Path: "/api/v1/alert-rules", ID: "alert_rules.create", Tag: "alerting", Summary: "Create an alert rule", MinRole: RoleOperator, Audit: true,
			Request: RuleInput{}, Response: store.AlertRule{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.saveRule(r, "") }},
		{Method: "PUT", Path: "/api/v1/alert-rules/{id}", ID: "alert_rules.update", Tag: "alerting", Summary: "Replace an alert rule (disabling resolves its alerts silently)", MinRole: RoleOperator, Audit: true,
			Params: []openapi.Param{idParam}, Request: RuleInput{}, Response: store.AlertRule{}, Handler: byID(s.saveRule)},
		{Method: "DELETE", Path: "/api/v1/alert-rules/{id}", ID: "alert_rules.delete", Tag: "alerting", Summary: "Delete an alert rule", MinRole: RoleOperator, Audit: true,
			Params: []openapi.Param{idParam}, Handler: byID(func(r *http.Request, id string) (any, error) { return nil, s.b.DeleteRule(r.Context(), id) })},
		{Method: "GET", Path: "/api/v1/alert-channels", ID: "alert_channels.list", Tag: "alerting", Summary: "List notification channels", MinRole: RoleAuditor, Response: []store.AlertChannel{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ListChannels(r.Context()) }},
		{Method: "POST", Path: "/api/v1/alert-channels", ID: "alert_channels.create", Tag: "alerting", Summary: "Create a notification channel (webhook, email, syslog)", MinRole: RoleAdmin, Audit: true,
			Request: ChannelInput{}, Response: store.AlertChannel{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.saveChannel(r, "") }},
		{Method: "PUT", Path: "/api/v1/alert-channels/{id}", ID: "alert_channels.update", Tag: "alerting", Summary: "Replace a channel (omit secret to keep it)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Request: ChannelInput{}, Response: store.AlertChannel{}, Handler: byID(s.saveChannel)},
		{Method: "DELETE", Path: "/api/v1/alert-channels/{id}", ID: "alert_channels.delete", Tag: "alerting", Summary: "Delete a channel (removed from every rule)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Handler: byID(func(r *http.Request, id string) (any, error) { return nil, s.b.DeleteChannel(r.Context(), id) })},
		{Method: "POST", Path: "/api/v1/alert-channels/{id}/test", ID: "alert_channels.test", Tag: "alerting", Summary: "Send a test notification", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: byID(func(r *http.Request, id string) (any, error) {
				if s.alerts == nil {
					return nil, errf(http.StatusServiceUnavailable, "alerting.unavailable", "alerting is not running")
				}
				c, err := s.b.GetChannel(r.Context(), id)
				if err != nil {
					return nil, err
				}
				if err := s.alerts.Test(r.Context(), c); err != nil {
					return nil, errf(http.StatusBadGateway, "alerting.delivery_failed", "%v", err)
				}
				return nil, nil
			})},
	}
}
