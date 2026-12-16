package snmp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sync"
)

// IANAifType values (RFC 2863, IANAifType-MIB) the appliance reports.
const (
	IfTypeOther    = 1
	IfTypeEthernet = 6
	IfTypePPP      = 23
	IfTypeLoopback = 24
	IfTypeTunnel   = 131
	IfTypeL2VLAN   = 135
	IfTypeLAG      = 161
	IfTypeBridge   = 209
)

// Interface is one row of the interface tables.
type Interface struct {
	Name  string // ifName and ifDescr: the configuration's interface name
	Alias string // ifAlias: the description
	Type  int
	MTU   int
	// SpeedBps is the link speed in bit/s (0 = unknown).
	SpeedBps        uint64
	MAC             []byte
	AdminUp, OperUp bool
	// Physical is set for ports with a connector (ifConnectorPresent).
	Physical bool

	// The unicast counters carry every packet: VPP does not split unicast from multicast and
	// broadcast by default, so the multicast and broadcast columns are not served (ADR-0080).
	InOctets, InUcast, InDiscards, InErrors     uint64
	OutOctets, OutUcast, OutDiscards, OutErrors uint64
}

// Registered subtrees of the IF-MIB the subagent serves.
var (
	OIDIfNumber = MustOID("1.3.6.1.2.1.2.1")
	OIDIfTable  = MustOID("1.3.6.1.2.1.2.2")
	OIDIfXTable = MustOID("1.3.6.1.2.1.31.1.1")
	IFMIBTrees  = []OID{OIDIfNumber, OIDIfTable, OIDIfXTable}

	ifEntry  = OIDIfTable.Append(1)
	ifXEntry = OIDIfXTable.Append(1)
)

func status(up bool) Value {
	if up {
		return Integer(1)
	}
	return Integer(2)
}

func truth(b bool) Value { return status(b) } // TruthValue: true(1), false(2)

// IFMIB returns ifNumber, ifTable and ifXTable for the interfaces, indexed by index.
func IFMIB(ifs []Interface, index func(name string) int32) []VarBind {
	out := []VarBind{{Name: OIDIfNumber.Append(0), Value: Integer(int64(len(ifs)))}}
	c32 := func(v uint64) Value { return Counter32(uint32(v)) } // the low 32 bits wrap like a 32-bit counter
	for _, i := range ifs {
		idx := uint32(index(i.Name))
		speed := uint32(min(i.SpeedBps, math.MaxUint32))
		mac := i.MAC
		if mac == nil {
			mac = []byte{}
		}
		col := func(entry OID, c uint32, v Value) {
			out = append(out, VarBind{Name: entry.Append(c, idx), Value: v})
		}
		col(ifEntry, 1, Integer(int64(idx)))
		col(ifEntry, 2, String(i.Name))
		col(ifEntry, 3, Integer(int64(i.Type)))
		col(ifEntry, 4, Integer(int64(i.MTU)))
		col(ifEntry, 5, Gauge32(speed))
		col(ifEntry, 6, Bytes(mac))
		col(ifEntry, 7, status(i.AdminUp))
		col(ifEntry, 8, status(i.OperUp))
		col(ifEntry, 9, TimeTicks(0))
		col(ifEntry, 10, c32(i.InOctets))
		col(ifEntry, 11, c32(i.InUcast))
		col(ifEntry, 13, c32(i.InDiscards))
		col(ifEntry, 14, c32(i.InErrors))
		col(ifEntry, 15, Counter32(0))
		col(ifEntry, 16, c32(i.OutOctets))
		col(ifEntry, 17, c32(i.OutUcast))
		col(ifEntry, 19, c32(i.OutDiscards))
		col(ifEntry, 20, c32(i.OutErrors))

		col(ifXEntry, 1, String(i.Name))
		col(ifXEntry, 6, Counter64(i.InOctets))
		col(ifXEntry, 7, Counter64(i.InUcast))
		col(ifXEntry, 10, Counter64(i.OutOctets))
		col(ifXEntry, 11, Counter64(i.OutUcast))
		col(ifXEntry, 14, Integer(2)) // ifLinkUpDownTrapEnable: disabled (no traps)
		col(ifXEntry, 15, Gauge32(uint32(i.SpeedBps/1_000_000)))
		col(ifXEntry, 16, truth(false))
		col(ifXEntry, 17, truth(i.Physical))
		col(ifXEntry, 18, String(i.Alias))
		col(ifXEntry, 19, TimeTicks(0))
	}
	return out
}

// IndexStore gives each interface name a persistent ifIndex (ADR-0080 §3): assigned on first
// sight, kept in a file, never reused for another name.
type IndexStore struct {
	path string
	mu   sync.Mutex
	st   indexFile
}

type indexFile struct {
	Next  int32            `json:"next"`
	Names map[string]int32 `json:"names"`
}

// OpenIndexStore loads the store at path (a missing file is an empty store).
func OpenIndexStore(path string) (*IndexStore, error) {
	s := &IndexStore{path: path, st: indexFile{Next: 1, Names: map[string]int32{}}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	var f indexFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("snmp: ifIndex file %s: %w", path, err)
	}
	if f.Names == nil {
		f.Names = map[string]int32{}
	}
	for _, i := range f.Names {
		f.Next = max(f.Next, i+1)
	}
	f.Next = max(f.Next, 1)
	s.st = f
	return s, nil
}

// Index returns name's ifIndex, assigning and saving a new one on first sight. A failed save
// is returned with the index, which then only lasts until the agent restarts.
func (s *IndexStore) Index(name string) (int32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i, ok := s.st.Names[name]; ok {
		return i, nil
	}
	i := s.st.Next
	s.st.Names[name] = i
	s.st.Next++
	return i, s.save()
}

func (s *IndexStore) save() error {
	if s.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
