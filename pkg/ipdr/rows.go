package ipdr

// Rows the writers store (JSONEachRow). The tables are in ClickHouse migration 022.

// LoginRow mirrors gencore.logins.
type LoginRow struct {
	DeviceID   string `json:"device_id"`
	LoginID    string `json:"login_id"`
	User       string `json:"user"`
	MAC        string `json:"mac"`
	Addr       string `json:"addr"`
	Prefix6    string `json:"prefix6"`
	PD6        string `json:"pd6"`
	Source     string `json:"source"`
	NAS        string `json:"nas"`
	NASPort    string `json:"nas_port"`
	Profile    string `json:"profile"`
	Hostname   string `json:"hostname"`
	StartTS    string `json:"start_ts"`
	StopTS     string `json:"stop_ts"`
	LastSeen   string `json:"last_seen"`
	StartExact uint8  `json:"start_exact"`
	StopCause  string `json:"stop_cause"`
	BytesIn    uint64 `json:"bytes_in"`
	BytesOut   uint64 `json:"bytes_out"`
	UpdatedAt  string `json:"updated_at"`
}

// BlockRow mirrors gencore.nat_blocks.
type BlockRow struct {
	DeviceID  string `json:"device_id"`
	Kind      string `json:"kind"`
	Inside    string `json:"inside"`
	Public    string `json:"public"`
	FirstPort uint16 `json:"first_port"`
	LastPort  uint16 `json:"last_port"`
	User      string `json:"user"`
	StartTS   string `json:"start_ts"`
	StopTS    string `json:"stop_ts"`
	UpdatedAt string `json:"updated_at"`
}

// MappingRow mirrors gencore.nat_mappings.
type MappingRow struct {
	DeviceID     string `json:"device_id"`
	Name         string `json:"name"`
	HostFirst    string `json:"host_first"`
	HostLast     string `json:"host_last"`
	PublicRanges string `json:"public_ranges"`
	PortFirst    uint16 `json:"port_first"`
	PortLast     uint16 `json:"port_last"`
	BlockSize    uint16 `json:"block_size"`
	StartTS      string `json:"start_ts"`
	StopTS       string `json:"stop_ts"`
	UpdatedAt    string `json:"updated_at"`
}

// GapRow mirrors gencore.ipdr_gaps.
type GapRow struct {
	DeviceID string `json:"device_id"`
	Kind     string `json:"kind"`
	StartTS  string `json:"start_ts"`
	EndTS    string `json:"end_ts"`
	Lost     uint64 `json:"lost"`
	Detail   string `json:"detail"`
}

// Gap kinds.
const (
	GapLost          = "lost_messages"
	GapNotCollecting = "not_collecting"
	// Restarted is no gap: the data plane started anew, which ends every translation without a
	// record of it. Translations begun before end_ts had ended by then; start_ts is when the
	// previous data plane was last seen.
	Restarted = "restarted"
)

// Open is the stop time of what still lasts.
const Open = "1970-01-01 00:00:00.000"

// StartOnly marks nat_events rows of a source that logs only the start of a connection (the
// exporter column begins with it).
const StartOnly = "start-only"
