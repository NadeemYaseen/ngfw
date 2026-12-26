package routestate

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

// Captured on the lab appliance (FRR 10.3, 2026-11-27).
const bgpSummary = `{
"ipv4Unicast":{
  "routerId":"10.2.0.1","as":65001,"vrfId":0,"vrfName":"default","peerCount":1,
  "peers":{
    "10.2.0.10":{"hostname":"gencore-server","remoteAs":65002,"localAs":65001,"version":4,"msgRcvd":9,"msgSent":9,
      "peerUptime":"00:04:33","peerUptimeMsec":273000,"pfxRcd":1,"pfxSnt":2,"state":"Established","peerState":"OK",
      "connectionsEstablished":1,"connectionsDropped":0,"desc":"lab server","idType":"ipv4"}
  },
  "failedPeers":0,"totalPeers":1
}
}`

const ospfNeighbors = `{"neighbors":{"10.9.9.9":[{"priority":1,"nbrState":"Full/DR","converged":"Full","role":"DR",
  "upTimeInMsec":1000,"routerDeadIntervalTimerDueMsec":35000,"ifaceAddress":"10.1.0.254","ifaceName":"lan:10.1.0.1"}]}}`

func TestRead(t *testing.T) {
	r := &Reader{Netns: "dataplane", Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		switch {
		case strings.Contains(cmd, "ipv4 unicast summary"):
			return []byte(bgpSummary), nil
		case strings.Contains(cmd, "ipv6 unicast summary"):
			return []byte("{}"), nil
		case strings.Contains(cmd, "bfd peers"):
			return []byte(`[{"multihop":false,"peer":"10.2.0.10","local":"10.2.0.1","vrf":"default","interface":"wan","id":1,"status":"up","uptime":12},
				{"multihop":false,"peer":"10.1.0.254","local":"10.1.0.1","vrf":"default","interface":"lan","id":2,"status":"down","uptime":0}]`), nil
		case strings.Contains(cmd, "ospf neighbor"):
			return []byte(ospfNeighbors), nil
		}
		return nil, nil
	}}
	st, err := r.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Running || st.RouterID != "10.2.0.1" || st.LocalAS != 65001 || len(st.BGP) != 1 || len(st.OSPF) != 1 {
		t.Fatalf("status: %+v", st)
	}
	p := st.BGP[0]
	if p.Address != "10.2.0.10" || p.RemoteAS != 65002 || p.State != "Established" || p.UptimeSeconds != 273 ||
		p.PrefixesIn != 1 || p.PrefixesOut != 2 || p.Description != "lab server" || p.Family != "ipv4" || p.BFD != "up" {
		t.Fatalf("peer: %+v", p)
	}
	o := st.OSPF[0]
	if o.RouterID != "10.9.9.9" || o.Address != "10.1.0.254" || o.Interface != "lan" || o.State != "Full/DR" || o.BFD != "down" {
		t.Fatalf("ospf: %+v", o)
	}
}

func TestNotRunning(t *testing.T) {
	r := &Reader{Netns: "dataplane", Run: func(context.Context, string, ...string) ([]byte, error) {
		return nil, &exec.ExitError{}
	}}
	st, err := r.Read(context.Background())
	if err != nil || st.Running || st.BGP == nil {
		t.Fatalf("not running: %+v %v", st, err)
	}
}
