package analytics

import (
	"context"

	"github.com/gencore/ngfw/agent/internal/devclass"
)

// DHCPDevice is one MAC's DHCP identity (TEL-07, ADR-0129): what its DHCP client last said and
// when it was first and last seen.
type DHCPDevice struct {
	MAC         string `json:"mac"`
	FirstSeen   int64  `json:"first_seen"` // unix ms
	LastSeen    int64  `json:"last_seen"`
	Hostname    string `json:"hostname"`
	VendorClass string `json:"vendor_class" jsonschema:"description=DHCP option 60"`
	Fingerprint string `json:"fingerprint" jsonschema:"description=DHCP option 55 (parameter request list) in order\\, as 1\\,3\\,6\\,15"`
	// OSFamily and DeviceType are the classification of the fingerprint, vendor class, host name
	// and MAC by Gencore's rules (agent/internal/devclass), made when the list is read.
	OSFamily   string `json:"os_family"`
	DeviceType string `json:"device_type"`
	Addr       string `json:"addr" jsonschema:"description=The latest address a DHCP ack gave it or it used; empty when unknown"`
	Messages   uint64 `json:"messages"`
}

// dhcpDeviceSelect reads the rollup per MAC (migration 013). The inner aliases differ from the
// columns: an alias named like the aggregate column it merges would shadow it.
const dhcpDeviceSelect = `SELECT mac, fs AS first_seen, ls AS last_seen, h AS hostname, v AS vendor_class, fp AS fingerprint,
  IPv6NumToString(a) AS addr, n AS messages
FROM (
  SELECT mac, toUnixTimestamp64Milli(min(first_seen)) AS fs, toUnixTimestamp64Milli(max(last_seen)) AS ls,
         argMaxMerge(hostname) AS h, argMaxMerge(vendor_class) AS v, argMaxMerge(fingerprint) AS fp, argMaxMerge(addr) AS a,
         sum(messages) AS n
  FROM dhcp_devices WHERE device_id = {device:String} GROUP BY mac
)`

// qDHCPDevices lists the MACs seen in the window, most recent first; text matches the MAC,
// host name or vendor class.
const qDHCPDevices = dhcpDeviceSelect + `
WHERE ls >= toUnixTimestamp(now() - toIntervalMinute({minutes:UInt32})) * 1000
  AND ls < {before:Int64}
  AND ({text:String} = '' OR positionCaseInsensitive(mac, {text:String}) > 0 OR positionCaseInsensitive(h, {text:String}) > 0
       OR positionCaseInsensitive(v, {text:String}) > 0)
  AND ({has_ip:UInt8} = 0 OR a = toIPv6({ip:String}))
ORDER BY ls DESC
LIMIT {limit:UInt16}`

// qClientDHCP is one client's DHCP identity: by its MAC when the identity has one, else by the
// address DHCP last gave.
const qClientDHCP = dhcpDeviceSelect + `
WHERE ({mac:String} != '' AND mac = {mac:String}) OR ({mac:String} = '' AND a = toIPv6({ip:String}))
ORDER BY ls DESC
LIMIT 1`

func (d *DHCPDevice) finish() {
	d.Addr = unmapOrEmpty(d.Addr)
	if d.Addr != "" {
		d.Addr = unmap(d.Addr)
	}
	r := devclass.Classify(devclass.Evidence{Hostname: d.Hostname, MAC: d.MAC, DHCPVendor: d.VendorClass, DHCPParams: d.Fingerprint})
	d.OSFamily, d.DeviceType = r.OS, r.Type
}

// DHCPDevices lists the DHCP identities of the MACs seen in the window (up to "all": they are
// kept a year after they were last seen), most recent first. f.IP is the latest address, f.Text
// a substring of the MAC, host name or vendor class.
func (c *Client) DHCPDevices(ctx context.Context, f Filter) ([]DHCPDevice, error) {
	f.Long = true
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	out := []DHCPDevice{}
	if err := c.query(ctx, qDHCPDevices, p, &out); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].finish()
	}
	return out, nil
}

// DNSAnswer is one DNS response to an A or AAAA question gdpi saw (ADR-0129).
type DNSAnswer struct {
	TS      int64    `json:"ts"` // unix ms
	Client  string   `json:"client"`
	Server  string   `json:"server"`
	Query   string   `json:"query"`
	QType   string   `json:"qtype" jsonschema:"enum=A,enum=AAAA"`
	Rcode   string   `json:"rcode" jsonschema:"description=NOERROR\\, NXDOMAIN\\, SERVFAIL and so on"`
	Answers []string `json:"answers"`
	CNAME   string   `json:"cname" jsonschema:"description=The CNAME chain's last target\\, or empty"`
	TTL     uint32   `json:"ttl" jsonschema:"description=The lowest TTL of the answers\\, seconds"`
}

// qDNSAnswers lists the window's answers, newest first: ip is the client or one of the answer
// addresses, text a substring of the name or CNAME.
const qDNSAnswers = `SELECT toUnixTimestamp64Milli(dns_answers.ts) AS ts, IPv6NumToString(client_addr) AS client, IPv6NumToString(server_addr) AS server,
  query, toString(qtype) AS qtype, toString(rcode) AS rcode, arrayMap(x -> IPv6NumToString(x), dns_answers.answers) AS answers, cname, ttl
FROM dns_answers
WHERE device_id = {device:String}
  AND dns_answers.ts >= now() - toIntervalMinute({minutes:UInt32})
  AND toUnixTimestamp64Milli(dns_answers.ts) < {before:Int64}
  AND ({has_ip:UInt8} = 0 OR client_addr = toIPv6({ip:String}) OR has(dns_answers.answers, toIPv6({ip:String})))
  AND ({text:String} = '' OR positionCaseInsensitive(query, {text:String}) > 0 OR positionCaseInsensitive(cname, {text:String}) > 0)
ORDER BY dns_answers.ts DESC
LIMIT {limit:UInt16}`

// DNSAnswers lists the DNS answers of the window, newest first.
func (c *Client) DNSAnswers(ctx context.Context, f Filter) ([]DNSAnswer, error) {
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	out := []DNSAnswer{}
	if err := c.query(ctx, qDNSAnswers, p, &out); err != nil {
		return nil, err
	}
	for i := range out {
		a := &out[i]
		a.Client, a.Server = unmap(a.Client), unmap(a.Server)
		if a.Answers == nil {
			a.Answers = []string{}
		}
		for k, s := range a.Answers {
			a.Answers[k] = unmap(s)
		}
	}
	return out, nil
}
