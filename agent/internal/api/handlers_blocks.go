package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// BlockSource is alert-driven blocking (IDS-12, ADR-0054).
type BlockSource interface {
	// Blocks returns the blocked addresses, the latest flows alerts blocked and the counters.
	Blocks() BlocksInfo
	// Unblock removes an address block; ErrNotBlocked when the address is not blocked.
	Unblock(ctx context.Context, a netip.Addr) error
	// Block blocks an address by hand (ADR-0067); until zero: until unblocked.
	Block(ctx context.Context, a netip.Addr, until time.Time, reason, by string) error
	// BlockUser blocks every address the user is logged in at (ADR-0067).
	BlockUser(ctx context.Context, user string, until time.Time, reason, by string) error
	// UnblockUser removes a user block; ErrNotBlocked when the user is not blocked.
	UnblockUser(ctx context.Context, user string) error
}

// ErrOwnAddress is what a BlockSource returns for an address of the appliance itself.
var ErrOwnAddress = errors.New("the address is the appliance's own")

// ErrNotBlocked is what a BlockSource returns for an address it does not block.
var ErrNotBlocked = errors.New("address is not blocked")

// BlocksInfo is the state of alert-driven blocking.
type BlocksInfo struct {
	Addresses []BlockedAddress `json:"addresses"`
	Users     []BlockedUser    `json:"users" jsonschema:"description=Users blocked by hand\\, with where they are logged in now"`
	Flows     []BlockedFlow    `json:"flows" jsonschema:"description=The latest flows alerts blocked\\, newest first (at most 200)"`
	Stats     BlockStats       `json:"stats"`
	At        time.Time        `json:"at"`
}

// BlockedAddress is an address an alert blocked until a time.
type BlockedAddress struct {
	Addr      string     `json:"addr"`
	Since     time.Time  `json:"since"`
	Until     *time.Time `json:"until,omitempty" jsonschema:"description=Absent: a manual block until unblocked"`
	Profile   string     `json:"profile" jsonschema:"description=The IPS profile whose block policy matched (manual for blocks by hand)"`
	Signature string     `json:"signature"`
	SID       uint32     `json:"sid"`
	Peer      string     `json:"peer,omitempty" jsonschema:"description=The other address of the alert"`
	Manual    bool       `json:"manual,omitempty" jsonschema:"description=Blocked by an operator (ADR-0067); until is then absent when the block has no end"`
	Reason    string     `json:"reason,omitempty"`
	By        string     `json:"by,omitempty" jsonschema:"description=The operator who blocked it"`
}

// BlockedUser is a user an operator blocked (ADR-0067).
type BlockedUser struct {
	User      string     `json:"user"`
	Since     time.Time  `json:"since"`
	Until     *time.Time `json:"until,omitempty" jsonschema:"description=Absent: until unblocked"`
	Reason    string     `json:"reason,omitempty"`
	By        string     `json:"by,omitempty"`
	Addresses []string   `json:"addresses" jsonschema:"description=Where the user is logged in now: these addresses are blocked"`
}

// BlockRequest blocks a client address or a user by hand (ADR-0067). Exactly one of addr and
// user.
type BlockRequest struct {
	Addr    string `json:"addr,omitempty" jsonschema:"description=IPv4 or IPv6 address of the client"`
	User    string `json:"user,omitempty" jsonschema:"description=User name from the identity sources"`
	Minutes int    `json:"minutes,omitempty" jsonschema:"minimum=0,maximum=5256000,description=How long; 0 or absent: until unblocked"`
	Reason  string `json:"reason,omitempty" jsonschema:"maxLength=200"`
}

// BlockedFlow is a flow an alert blocked.
type BlockedFlow struct {
	At        time.Time `json:"at"`
	Proto     string    `json:"proto"`
	Src       string    `json:"src"`
	Dst       string    `json:"dst"`
	Profile   string    `json:"profile"`
	Signature string    `json:"signature"`
	SID       uint32    `json:"sid"`
	Severity  uint8     `json:"severity"`
}

// BlockStats are the blocker's counters since the agent started.
type BlockStats struct {
	Considered   uint64 `json:"considered" jsonschema:"description=Alerts a profile's block policy matched"`
	FlowsBlocked uint64 `json:"flows_blocked"`
	NotFound     uint64 `json:"not_found" jsonschema:"description=Alerts for flows the data plane does not track (not through a DPI interface\\, already ended)"`
	OtherProfile uint64 `json:"other_profile" jsonschema:"description=Alerts for flows whose IPS profile does not block on them"`
	Duplicates   uint64 `json:"duplicates" jsonschema:"description=Alerts for flows already handled"`
	Exceptions   uint64 `json:"exceptions" jsonschema:"description=Alerts with an endpoint in security.block_exceptions"`
	Dropped      uint64 `json:"dropped" jsonschema:"description=Alerts not considered: too many at once"`
	Errors       uint64 `json:"errors"`
}

// UnblockRequest names an address or a user to unblock (exactly one).
type UnblockRequest struct {
	Addr string `json:"addr,omitempty" jsonschema:"description=IPv4 or IPv6 address"`
	User string `json:"user,omitempty" jsonschema:"description=A user blocked by hand"`
}

func (s *Server) blocks() (BlockSource, error) {
	if s.opts.Blocks == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data-plane renderer is off on this appliance (dataplane.enabled=false)")
	}
	return s.opts.Blocks, nil
}

func (s *Server) handleBlocks(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	b, err := s.blocks()
	if err != nil {
		return nil, err
	}
	info := b.Blocks()
	if info.Addresses == nil {
		info.Addresses = []BlockedAddress{}
	}
	if info.Flows == nil {
		info.Flows = []BlockedFlow{}
	}
	if info.Users == nil {
		info.Users = []BlockedUser{}
	}
	info.At = time.Now().UTC()
	return info, nil
}

func (s *Server) handleUnblock(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	b, err := s.blocks()
	if err != nil {
		return nil, err
	}
	var req UnblockRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if req.User != "" && req.Addr == "" {
		if err := b.UnblockUser(r.Context(), req.User); err != nil {
			if errors.Is(err, ErrNotBlocked) {
				return nil, errf(http.StatusNotFound, "block.not_found", "%s is not blocked", req.User)
			}
			return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
		}
		return nil, nil
	}
	a, err := netip.ParseAddr(req.Addr)
	if err != nil || a.Zone() != "" {
		return nil, errf(http.StatusUnprocessableEntity, "request.invalid", "addr must be an IPv4 or IPv6 address")
	}
	a = a.Unmap()
	if err := b.Unblock(r.Context(), a); err != nil {
		if errors.Is(err, ErrNotBlocked) {
			return nil, errf(http.StatusNotFound, "block.not_found", "%s is not blocked", a)
		}
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	return nil, nil
}

func (s *Server) handleBlock(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	b, err := s.blocks()
	if err != nil {
		return nil, err
	}
	var req BlockRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	req.User = strings.TrimSpace(req.User)
	if (req.Addr == "") == (req.User == "") {
		return nil, errf(http.StatusUnprocessableEntity, "request.invalid", "give exactly one of addr and user")
	}
	if req.Minutes < 0 || req.Minutes > 5256000 || len(req.Reason) > 200 || len(req.User) > 128 {
		return nil, errf(http.StatusUnprocessableEntity, "request.invalid", "minutes must be 0 to 5256000 (10 years), reason at most 200 characters")
	}
	var until time.Time
	if req.Minutes > 0 {
		until = time.Now().Add(time.Duration(req.Minutes) * time.Minute)
	}
	if req.User != "" {
		err = b.BlockUser(r.Context(), req.User, until, req.Reason, p.User)
	} else {
		a, perr := netip.ParseAddr(req.Addr)
		if perr != nil || a.Zone() != "" {
			return nil, errf(http.StatusUnprocessableEntity, "request.invalid", "addr must be an IPv4 or IPv6 address")
		}
		err = b.Block(r.Context(), a.Unmap(), until, req.Reason, p.User)
	}
	switch {
	case errors.Is(err, ErrOwnAddress):
		return nil, errf(http.StatusUnprocessableEntity, "block.own_address", "%s is an address of this appliance", req.Addr)
	case err != nil:
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	return nil, nil
}
