package ipdr

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// Case is one request of an authority, or one internal matter, and what was done about it.
type Case struct {
	ID string `json:"id"`
	// Number is the running number people use, e.g. 2027-0012.
	Number string `json:"number"`
	CaseFields
	Status    string   `json:"status" jsonschema:"enum=open,enum=closed"`
	Owner     string   `json:"owner"`
	Assignees []string `json:"assignees"`
	Created   int64    `json:"created"`
	Updated   int64    `json:"updated"`
	Closed    int64    `json:"closed,omitempty"`
	// Reminded marks the reminders already sent.
	Reminded string `json:"reminded,omitempty"`
	// Events are the case's history: notes, changes, searches and downloads.
	Events []Event `json:"events"`
	// Revision counts the changes; an update names the one it was made from.
	Revision int `json:"revision"`
}

// CaseFields are what the people working on a case write.
type CaseFields struct {
	Title string `json:"title" jsonschema:"required,maxLength=200"`
	// Agency is who asks, Reference their number for the matter, Officer whom to answer.
	Agency    string `json:"agency,omitempty" jsonschema:"maxLength=200"`
	Reference string `json:"reference,omitempty" jsonschema:"maxLength=200"`
	Officer   string `json:"officer,omitempty" jsonschema:"maxLength=200"`
	Contact   string `json:"contact,omitempty" jsonschema:"maxLength=200"`
	// LegalBasis is the law, warrant or order the request rests on.
	LegalBasis string `json:"legal_basis,omitempty" jsonschema:"maxLength=500"`
	Received   int64  `json:"received,omitempty" jsonschema:"description=Unix ms"`
	Due        int64  `json:"due,omitempty" jsonschema:"description=Unix ms"`
	// Request is the request's own text.
	Request string `json:"request,omitempty" jsonschema:"maxLength=100000"`
}

// Event is one entry of a case's history.
type Event struct {
	At   int64  `json:"at"`
	By   string `json:"by"`
	Kind string `json:"kind" jsonschema:"enum=created,enum=changed,enum=note,enum=search,enum=download,enum=closed,enum=reopened"`
	Text string `json:"text,omitempty"`
	// Search is the search the event is about.
	Search string `json:"search,omitempty"`
}

// Case statuses.
const (
	CaseOpen   = "open"
	CaseClosed = "closed"
)

// Search statuses.
const (
	SearchRunning   = "running"
	SearchDone      = "done"
	SearchFailed    = "failed"
	SearchCancelled = "cancelled"
)

// Search is one stored search: who asked what, why, and the evidence of what was answered.
type Search struct {
	ID string `json:"id"`
	// Kind is lookup, or view for a subscriber's page (no evidence).
	Kind     string `json:"kind" jsonschema:"enum=lookup,enum=view"`
	By       string `json:"by"`
	CaseID   string `json:"case_id,omitempty"`
	Case     string `json:"case,omitempty" jsonschema:"description=The case's number"`
	Reason   string `json:"reason,omitempty"`
	Created  int64  `json:"created"`
	Finished int64  `json:"finished,omitempty"`
	Status   string `json:"status" jsonschema:"enum=running,enum=done,enum=failed,enum=cancelled"`
	Error    string `json:"error,omitempty"`
	// Title says in a line what was asked.
	Title string `json:"title"`
	Items int    `json:"items"`
	Done  int    `json:"done"`
	Found int    `json:"found"`
	// SHA256, KeyID and Signature are the evidence's.
	SHA256    string `json:"sha256,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	Signature string `json:"signature,omitempty"`
	// Evidence is the canonical JSON that was signed.
	Evidence json.RawMessage `json:"evidence,omitempty"`
}

// Settings are the portal's own settings.
type Settings struct {
	// Organisation names the operator on screens and reports.
	Organisation string `json:"organisation,omitempty" jsonschema:"maxLength=120"`
	Address      string `json:"address,omitempty" jsonschema:"maxLength=400"`
	Contact      string `json:"contact,omitempty" jsonschema:"maxLength=200"`
	// Logo is a PNG or JPEG image, base64.
	Logo     string `json:"logo,omitempty" jsonschema:"maxLength=400000"`
	LogoType string `json:"logo_type,omitempty" jsonschema:"enum=,enum=image/png,enum=image/jpeg"`
	// Color is the accent colour, #rrggbb.
	Color string `json:"color,omitempty" jsonschema:"pattern=^(#[0-9a-fA-F]{6})?$"`
	// Statement is printed at the end of each report (a citation, a confidentiality notice).
	Statement string `json:"statement,omitempty" jsonschema:"maxLength=2000"`
	// TimeZone (IANA) is how times are shown and how times without a zone are read.
	TimeZone string `json:"time_zone,omitempty" jsonschema:"maxLength=64"`
	// RemindHours is how long before a case is due a reminder is sent (0: 24).
	RemindHours int `json:"remind_hours,omitempty" jsonschema:"minimum=0,maximum=720"`
}

// CaseFilter selects cases.
type CaseFilter struct {
	// User limits to cases the user opened or is assigned to ("": all).
	User   string
	Status string
	Q      string
	Limit  int
}

// SearchFilter selects searches.
type SearchFilter struct {
	By     string
	CaseID string
	Before int64
	Limit  int
}

// ErrNotFound and ErrConflict are what a Store reports for a missing record and for an update
// made from an old revision.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("changed in the meantime")
)

// Store keeps cases, searches, contacts and settings. Nothing of a case or search is deleted.
// In Gencore Central ctx carries the tenant.
type Store interface {
	// CreateCase assigns the number.
	CreateCase(ctx context.Context, c *Case) error
	// UpdateCase replaces the case if its stored revision is rev, and raises it.
	UpdateCase(ctx context.Context, c *Case, rev int) error
	// AddCase stores an archived case as it is; ErrConflict when its id or number exists.
	AddCase(ctx context.Context, c *Case) error
	Case(ctx context.Context, id string) (*Case, error)
	// Cases lists newest first, without events.
	Cases(ctx context.Context, f CaseFilter) ([]Case, error)

	// PutSearch adds or replaces a search.
	PutSearch(ctx context.Context, s *Search) error
	Search(ctx context.Context, id string) (*Search, error)
	// Searches lists newest first, without evidence.
	Searches(ctx context.Context, f SearchFilter) ([]Search, error)

	Contacts(ctx context.Context) (map[string]Contact, error)
	// Contact is one subscriber's (lower-case name), ErrNotFound when there is none.
	Contact(ctx context.Context, user string) (*Contact, error)
	// FindContacts returns the subscriber names whose customer details contain q, at most 200.
	FindContacts(ctx context.Context, q string) ([]string, error)
	// PutContacts adds or replaces contacts by subscriber name; a nil value removes one.
	PutContacts(ctx context.Context, c map[string]*Contact) error

	Settings(ctx context.Context) (Settings, error)
	PutSettings(ctx context.Context, s Settings) error
}

// Visible reports whether user may see the case (administrators see all).
func (c *Case) Visible(user string, all bool) bool {
	if all || c.Owner == user {
		return true
	}
	for _, a := range c.Assignees {
		if a == user {
			return true
		}
	}
	return false
}

func (c *Case) event(now time.Time, by, kind, text, search string) {
	c.Events = append(c.Events, Event{At: now.UnixMilli(), By: by, Kind: kind, Text: text, Search: search})
	c.Updated = now.UnixMilli()
}
