package api

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// PPPoEServerStatus is the live state of the PPPoE server (DP-17, ADR-0092).
type PPPoEServerStatus struct {
	// State: running (configured and enabled), disabled or off (not configured).
	State    string               `json:"state" jsonschema:"enum=running,enum=disabled,enum=off"`
	Sessions []PPPoEServerSession `json:"sessions"`
	// Errors are session reports the agent could not read, by ppp interface.
	Errors map[string]string `json:"errors,omitempty"`
}

// PPPoEServerSession is one subscriber's session.
type PPPoEServerSession struct {
	// Interface is pppd's interface (ppp0, ...): what disconnect takes.
	Interface string    `json:"interface"`
	User      string    `json:"user"`
	MAC       string    `json:"mac"`
	Address   string    `json:"address"`
	Profile   string    `json:"profile"`
	SessionID uint16    `json:"session_id"`
	Since     time.Time `json:"since"`
	// Notice is why the session is in notice mode (ADR-0093): it reaches only the notice page.
	Notice string `json:"notice,omitempty" jsonschema:"enum=expired,enum=quota-daily,enum=quota-monthly"`
}

// PPPoEUsage is a subscriber's usage today and this month against their quota (ADR-0093).
type PPPoEUsage struct {
	User string `json:"user"`
	// Profile is the user's profile; Current the one in force (the over-quota profile once a
	// quota is reached).
	Profile string `json:"profile"`
	Current string `json:"current"`
	Notice  string `json:"notice,omitempty" jsonschema:"enum=expired,enum=quota-daily,enum=quota-monthly"`
	Online  bool   `json:"online"`
	// The quota of the profile (0: none); megabytes are 10^6 bytes.
	DailyMB        uint64 `json:"daily_mb,omitempty"`
	MonthlyMB      uint64 `json:"monthly_mb,omitempty"`
	DailyMinutes   uint32 `json:"daily_minutes,omitempty"`
	MonthlyMinutes uint32 `json:"monthly_minutes,omitempty"`
	// Day (YYYY-MM-DD) and Month (YYYY-MM) in the appliance's time zone, with what was used.
	Day          string `json:"day"`
	DayBytes     uint64 `json:"day_bytes"`
	DaySeconds   uint64 `json:"day_seconds"`
	Month        string `json:"month"`
	MonthBytes   uint64 `json:"month_bytes"`
	MonthSeconds uint64 `json:"month_seconds"`
}

// PPPoEUsageList is every subscriber's usage.
type PPPoEUsageList struct {
	Users []PPPoEUsage `json:"users"`
}

// PPPoEAccountingRecord is one accounting record: a session's start, interim or stop.
type PPPoEAccountingRecord struct {
	Type      string    `json:"type" jsonschema:"enum=start,enum=interim,enum=stop"`
	Time      time.Time `json:"time"`
	SessionID string    `json:"session_id"`
	User      string    `json:"user"`
	MAC       string    `json:"mac"`
	Address   string    `json:"address"`
	Profile   string    `json:"profile"`
	Notice    string    `json:"notice,omitempty"`
	Since     time.Time `json:"since"`
	Seconds   uint64    `json:"seconds"`
	// InBytes came from the subscriber, OutBytes went to them.
	InBytes  uint64 `json:"in_bytes"`
	OutBytes uint64 `json:"out_bytes"`
	// Cause ends a stop record: user-request, admin-reset, revoked, quota, expired,
	// notice-change, duplicate or server-stop.
	Cause string `json:"cause,omitempty"`
}

// PPPoEAccountingList is the accounting records of a period.
type PPPoEAccountingList struct {
	Records []PPPoEAccountingRecord `json:"records"`
}

// PPPoEServerControl is the PPPoE server's live side.
type PPPoEServerControl interface {
	Status() PPPoEServerStatus
	// Disconnect ends the session on a ppp interface; ErrNoPPPoESession when there is none.
	Disconnect(iface string) error
	Usage() []PPPoEUsage
	// Accounting returns the records from from to to, of one user when user is set; csv
	// renders them as CSV instead.
	Accounting(from, to time.Time, user string) ([]PPPoEAccountingRecord, error)
	AccountingCSV(from, to time.Time, user string) ([]byte, error)
}

// ErrNoPPPoESession is what PPPoEServerControl.Disconnect returns for an unknown session.
var ErrNoPPPoESession = errors.New("no such PPPoE session")

func (s *Server) handlePPPoEServer(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.PPPoEServer == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	st := s.opts.PPPoEServer.Status()
	if st.Sessions == nil {
		st.Sessions = []PPPoEServerSession{}
	}
	return st, nil
}

func (s *Server) handlePPPoEServerDisconnect(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.PPPoEServer == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	iface := r.PathValue("interface")
	auditDetail(r, "interface", iface)
	if err := s.opts.PPPoEServer.Disconnect(iface); err != nil {
		if errors.Is(err, ErrNoPPPoESession) {
			return nil, errf(http.StatusNotFound, "pppoe.no_session", "no PPPoE session on %s", iface)
		}
		return nil, errf(http.StatusConflict, "pppoe.disconnect", "%s", err.Error())
	}
	return nil, nil
}

func (s *Server) handlePPPoEServerUsage(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.PPPoEServer == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	u := s.opts.PPPoEServer.Usage()
	if u == nil {
		u = []PPPoEUsage{}
	}
	return PPPoEUsageList{Users: u}, nil
}

// maxAccountingSpan bounds one accounting query (records are kept 13 months).
const maxAccountingSpan = 400 * 24 * time.Hour

func (s *Server) handlePPPoEServerAccounting(w http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.PPPoEServer == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	q := r.URL.Query()
	to := time.Now()
	from := to.AddDate(0, 0, -31)
	for name, t := range map[string]*time.Time{"from": &from, "to": &to} {
		if v := q.Get(name); v != "" {
			p, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return nil, errf(http.StatusBadRequest, "request.bad_time", "%s: an RFC 3339 time expected", name)
			}
			*t = p
		}
	}
	if !from.Before(to) || to.Sub(from) > maxAccountingSpan {
		return nil, errf(http.StatusBadRequest, "request.bad_range", "from must be before to, at most 400 days apart")
	}
	user := q.Get("user")
	switch q.Get("format") {
	case "", "json":
		rs, err := s.opts.PPPoEServer.Accounting(from, to, user)
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "pppoe.accounting", "%s", err.Error())
		}
		if rs == nil {
			rs = []PPPoEAccountingRecord{}
		}
		return PPPoEAccountingList{Records: rs}, nil
	case "csv":
		b, err := s.opts.PPPoEServer.AccountingCSV(from, to, user)
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "pppoe.accounting", "%s", err.Error())
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="pppoe-accounting-%s.csv"`, from.Format("2006-01-02")))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
		return responded, nil
	}
	return nil, errf(http.StatusBadRequest, "request.bad_format", "format: json or csv")
}
