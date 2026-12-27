// Package devclass classifies client devices from passive evidence (TEL-07, ADR-0100): the host
// name a device gave DHCP, its DHCP request's vendor class and parameter request list
// (ADR-0129), the HTTP user agents seen from its address, the applications it used and its MAC
// address. The rules are Gencore's own; no third-party fingerprint database is used.
package devclass

import (
	"github.com/gencore/ngfw/pkg/oui"
	"net"
	"regexp"
	"sort"
	"strings"
)

// Device types.
const (
	Phone       = "phone"
	Tablet      = "tablet"
	Computer    = "computer"
	TV          = "tv"
	GameConsole = "game-console"
	Printer     = "printer"
	IoT         = "iot"
	VoIP        = "voip"    // desk IP phones
	Network     = "network" // access points, switches, routers
)

// Evidence is what is known about one client.
type Evidence struct {
	Hostname   string
	MAC        string
	UserAgents []string
	Apps       []string // application names (nDPI, "TLS.AppleiCloud" or "AppleiCloud")
	// DHCPVendor is the vendor class (option 60) of the device's DHCP request (ADR-0129).
	DHCPVendor string
	// DHCPParams is its parameter request list (option 55) in order, as "1,3,6,15".
	DHCPParams string
}

// Result is the classification. Empty fields are unknown.
type Result struct {
	Type   string `json:"type"`
	OS     string `json:"os"`
	Vendor string `json:"vendor"`
	// Confidence is high (a browser identified itself, or several signals agree), medium or low.
	Confidence string `json:"confidence"`
	// RandomMAC: the MAC address is locally administered, as phones and recent laptops use per
	// network for privacy; it names no vendor.
	RandomMAC bool `json:"random_mac"`
	// MACVendor is the organisation the MAC address's block is assigned to (IEEE listing,
	// ADR-0154): the device's maker, or often the maker of its network chip.
	MACVendor string `json:"mac_vendor,omitempty"`
	// Evidence names the signals used, for example "user-agent: iPhone".
	Evidence []string `json:"evidence"`
}

// guess is what one rule says; empty fields say nothing.
type guess struct {
	typ, os, vendor string
}

type rule struct {
	re *regexp.Regexp
	g  guess
}

func r(expr, typ, os, vendor string) rule {
	return rule{regexp.MustCompile("(?i)" + expr), guess{typ, os, vendor}}
}

// Signal weights: a browser's user agent names its platform; a host name is usually the
// default the system chose but can be anything; an application only hints.
const (
	wUA   = 3
	wHost = 2
	wApp  = 1
	wMAC  = 1
	// The DHCP client names itself in its vendor class; the order of its parameter request
	// list is fixed by the client software, so it names that software's OS family (ADR-0129).
	wDHCPVendor = 3
	wDHCPParams = 2
)

// userAgentRules are tried in order; the first match wins for each user agent.
var userAgentRules = []rule{
	r(`xbox`, GameConsole, "", "Microsoft"),
	r(`playstation`, GameConsole, "", "Sony"),
	r(`nintendo`, GameConsole, "", "Nintendo"),
	r(`appletv|apple ?tv|tvos`, TV, "tvOS", "Apple"),
	r(`roku`, TV, "", "Roku"),
	r(`crkey`, TV, "", "Google"),
	r(`web0s|webos`, TV, "webOS", "LG"),
	r(`tizen.*tv|smart-?tv|hbbtv`, TV, "", ""),
	r(`iphone`, Phone, "iOS", "Apple"),
	r(`ipad`, Tablet, "iPadOS", "Apple"),
	r(`android.*mobile`, Phone, "Android", ""),
	r(`android`, Tablet, "Android", ""),
	r(`windows phone`, Phone, "Windows", ""),
	r(`windows nt|win64|wow64`, Computer, "Windows", ""),
	r(`cros `, Computer, "ChromeOS", ""),
	r(`macintosh|mac os x`, Computer, "macOS", "Apple"),
	r(`x11; .*linux|ubuntu|fedora`, Computer, "Linux", ""),
	// Non-browser agents of the operating system itself.
	r(`windows-update-agent|microsoft-delivery-optimization|microsoft-cryptoapi|microsoft ncsi`, "", "Windows", ""),
	r(`cfnetwork|darwin/`, "", "", "Apple"),
	r(`dalvik`, "", "Android", ""),
}

// Android user agents carry the model; a few prefixes name the maker.
var androidModelRules = []rule{
	r(`; (sm-|gt-|samsung)`, "", "", "Samsung"),
	r(`; pixel`, "", "", "Google"),
	r(`; (redmi|mi |poco)`, "", "", "Xiaomi"),
	r(`; (huawei|honor)`, "", "", "Huawei"),
	r(`; (oneplus|cph)`, "", "", "OnePlus/Oppo"),
	r(`; moto`, "", "", "Motorola"),
}

// hostnameRules: default names systems give themselves, and common device names.
var hostnameRules = []rule{
	r(`iphone`, Phone, "iOS", "Apple"),
	r(`ipad`, Tablet, "iPadOS", "Apple"),
	r(`apple-?tv`, TV, "tvOS", "Apple"),
	r(`macbook|imac|mac-?mini|mac-?pro|^mbp`, Computer, "macOS", "Apple"),
	r(`^(desktop|laptop)-[a-z0-9]{7}$`, Computer, "Windows", ""),
	r(`^android[-_][0-9a-f]+$`, Phone, "Android", ""),
	r(`galaxy`, Phone, "Android", "Samsung"),
	r(`^pixel`, Phone, "Android", "Google"),
	r(`^(redmi|xiaomi|poco)`, Phone, "Android", "Xiaomi"),
	r(`^(huawei|honor)`, Phone, "Android", "Huawei"),
	r(`kindle`, Tablet, "Fire OS", "Amazon"),
	r(`chromecast`, TV, "", "Google"),
	r(`roku`, TV, "", "Roku"),
	r(`lgwebostv|webos`, TV, "webOS", "LG"),
	r(`bravia`, TV, "", "Sony"),
	r(`xbox`, GameConsole, "", "Microsoft"),
	r(`^ps[345]|playstation`, GameConsole, "", "Sony"),
	r(`nintendo`, GameConsole, "", "Nintendo"),
	r(`^hp[0-9a-f]{6}|^npi[0-9a-f]{6}|officejet|laserjet|deskjet`, Printer, "", "HP"),
	r(`^br[nw][0-9a-f]{12}$|^brother`, Printer, "", "Brother"),
	r(`^epson`, Printer, "", "Epson"),
	r(`^canon`, Printer, "", "Canon"),
	r(`^xrx|xerox`, Printer, "", "Xerox"),
	r(`^(esp[-_]|esp32|esp8266)`, IoT, "", "Espressif"),
	r(`^shelly`, IoT, "", "Shelly"),
	r(`tasmota`, IoT, "", ""),
	r(`^(echo|amazon-)`, IoT, "", "Amazon"),
	r(`^(sonos|sonoszp)`, IoT, "", "Sonos"),
	r(`raspberrypi`, Computer, "Linux", "Raspberry Pi"),
}

// dhcpVendorRules match the DHCP vendor class identifier (option 60). Written from public
// descriptions of these DHCP clients; unverified against a customer network (ADR-0129).
var dhcpVendorRules = []rule{
	r(`^msft (5\.0|98)`, Computer, "Windows", ""),
	r(`^android-dhcp`, "", "Android", ""),
	r(`^dhcpcd.*raspberry pi`, Computer, "Linux", "Raspberry Pi"),
	r(`^dhcpcd-`, "", "Linux", ""), // also Android before 9, which used dhcpcd
	r(`^udhcpc?\b`, IoT, "Linux", ""),
	r(`jetdirect|^hewlett-packard|^hp printer`, Printer, "", "HP"),
	r(`^(canon|epson|brother|xerox|lexmark|ricoh|kyocera)`, Printer, "", ""),
	r(`^cisco.*ip phone|^(polycom|aastra|yealink|grandstream|snom)`, VoIP, "", ""),
	r(`^(ubnt|ubiquiti)`, Network, "", "Ubiquiti"),
	r(`^cisco ap|^airespace`, Network, "", "Cisco"),
	r(`^aruba`, Network, "", "Aruba"),
	r(`^mikrotik`, Network, "", "MikroTik"),
	r(`^pxeclient`, Computer, "", ""),
	r(`^playstation`, GameConsole, "", "Sony"),
	r(`^nintendo`, GameConsole, "", "Nintendo"),
	r(`^sonos`, IoT, "", "Sonos"),
}

// dhcpParamsRules match the parameter request list (option 55, "1,3,6,15"): the orders the
// common DHCP clients send. Unverified against a customer network (ADR-0129).
var dhcpParamsRules = []struct {
	rule
	name string // what the evidence says
}{
	{r(`^1,3,6,15,31,33,43,44,46,47,119,121,249,252`, Computer, "Windows", ""), "Windows 10/11"},
	{r(`^1,15,3,6,44,46,47,31,33,121,249,43`, Computer, "Windows", ""), "Windows 7/8"},
	// Apple's client: macOS also asks for LDAP (95) and NetBIOS (44, 46); iOS and iPadOS do not.
	{r(`^1,121,3,6,15,(108,114,)?119,252(,.*)?,(95|44|46)(,|$)`, Computer, "macOS", "Apple"), "macOS"},
	{r(`^1,121,3,6,15,(108,114,)?119,252`, "", "iOS", "Apple"), "iOS/iPadOS"},
	{r(`^1,3,6,15,26,28,51,58,59,43`, "", "Android", ""), "Android"},
	{r(`^1,28,2,3,15,6,119,12,44,47,26,121,42`, "", "Linux", ""), "ISC dhclient (Linux)"},
	// systemd-networkd sends its list sorted (lab 2026-12-27: "1,3,6,12,15,33,42,114,120,121,162"),
	// as BusyBox udhcpc's default "1,3,6,12,15,28,42" starts: both Linux, of any device type.
	{r(`^1,3,6,12,15(,|$)`, "", "Linux", ""), "systemd-networkd or udhcpc (Linux)"},
}

// appRules: applications that only one platform uses (nDPI names).
var appRules = []rule{
	r(`^(appleicloud|appleitunes|applesiri|applepush|applestore|facetime|imessage)$`, "", "", "Apple"),
	r(`^windowsupdate$`, "", "Windows", ""),
	r(`^(googleplay|playstore)$`, "", "Android", ""),
	r(`^xbox$`, GameConsole, "", "Microsoft"),
	r(`^playstation$`, GameConsole, "", "Sony"),
	r(`^nintendo$`, GameConsole, "", "Nintendo"),
}

// tally counts weighted votes per value of one field.
type tally map[string]int

func (t tally) add(v string, w int) {
	if v != "" {
		t[v] += w
	}
}

// best returns the value with the most weight (ties broken by name, for stable output).
func (t tally) best() (string, int) {
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var top string
	n := 0
	for _, k := range keys {
		if t[k] > n {
			top, n = k, t[k]
		}
	}
	return top, n
}

// Classify combines the evidence into one result.
func Classify(e Evidence) Result {
	types, oses, vendors := tally{}, tally{}, tally{}
	res := Result{Evidence: []string{}}
	vote := func(g guess, w int, why string) {
		types.add(g.typ, w)
		oses.add(g.os, w)
		vendors.add(g.vendor, w)
		res.Evidence = append(res.Evidence, why)
	}
	browser := false
	for _, ua := range e.UserAgents {
		for _, x := range userAgentRules {
			if m := x.re.FindString(ua); m != "" {
				g := x.g
				if g.os == "Android" {
					for _, y := range androidModelRules {
						if y.re.MatchString(ua) {
							g.vendor = y.g.vendor
							break
						}
					}
				}
				browser = browser || g.typ != ""
				vote(g, wUA, "user-agent: "+m)
				break
			}
		}
	}
	if h := strings.TrimSpace(e.Hostname); h != "" {
		h = strings.SplitN(h, ".", 2)[0]
		for _, x := range hostnameRules {
			if x.re.MatchString(h) {
				vote(x.g, wHost, "host name: "+h)
				break
			}
		}
	}
	if v := strings.TrimSpace(e.DHCPVendor); v != "" {
		for _, x := range dhcpVendorRules {
			if x.re.MatchString(v) {
				vote(x.g, wDHCPVendor, "DHCP vendor class: "+v)
				break
			}
		}
	}
	if p := strings.ReplaceAll(e.DHCPParams, " ", ""); p != "" {
		for _, x := range dhcpParamsRules {
			if x.re.MatchString(p) {
				vote(x.g, wDHCPParams, "DHCP fingerprint: "+x.name)
				break
			}
		}
	}
	for _, a := range e.Apps {
		a = a[strings.LastIndexByte(a, '.')+1:] // "TLS.AppleiCloud": the application, not the protocol
		for _, x := range appRules {
			if x.re.MatchString(a) {
				vote(x.g, wApp, "application: "+a)
				break
			}
		}
	}
	if mac, err := net.ParseMAC(e.MAC); err == nil && len(mac) == 6 && mac[0]&0x02 != 0 && mac[0]&0x01 == 0 {
		res.RandomMAC = true
		res.Evidence = append(res.Evidence, "private (randomized) MAC address")
	} else if org, ok := oui.Lookup(e.MAC); ok {
		res.MACVendor = org
		// Only a maker of whole devices names the device's maker; a chip maker (Intel,
		// Espressif, Murata) does not. The weakest vote: any other signal outweighs it.
		if maker := deviceMaker(org); maker != "" {
			vote(guess{vendor: maker}, wMAC, "MAC address maker: "+org)
		} else {
			res.Evidence = append(res.Evidence, "MAC address maker: "+org+" (network chip or module maker)")
		}
	}
	var nType, nOS int
	res.Type, nType = types.best()
	res.OS, nOS = oses.best()
	// A DHCP client may name only the OS family: its weight counts as well.
	nType = max(nType, nOS)
	res.Vendor, _ = vendors.best()
	// The OS implies the vendor for the platforms one maker builds.
	if res.Vendor == "" {
		switch res.OS {
		case "iOS", "iPadOS", "macOS", "tvOS":
			res.Vendor = "Apple"
		case "Fire OS":
			res.Vendor = "Amazon"
		}
	}
	switch {
	case res.Type == "" && res.OS == "" && res.Vendor == "":
		res.Confidence = ""
	case browser && nType >= wUA || nType >= wUA+wHost:
		res.Confidence = "high"
	case nType >= wHost:
		res.Confidence = "medium"
	default:
		res.Confidence = "low"
	}
	return res
}

// deviceMakers are IEEE organisation names (shortened by tools/oui-gen) of makers of whole
// devices, by the name the rules use. A name matches when it starts with the key (case
// ignored) followed by the end or a space. Others (chip and module makers, contract
// manufacturers) are shown as the MAC maker only.
var deviceMakers = []struct{ prefix, maker string }{
	{"apple", "Apple"}, {"samsung", "Samsung"}, {"google", "Google"}, {"microsoft", "Microsoft"},
	{"sony", "Sony"}, {"nintendo", "Nintendo"}, {"huawei", "Huawei"}, {"xiaomi", "Xiaomi"},
	{"amazon", "Amazon"}, {"roku", "Roku"}, {"sonos", "Sonos"}, {"lg electronics", "LG"},
	{"lg innotek", "LG"}, {"hewlett packard", "HP"}, {"hp", "HP"}, {"hp inc", "HP"},
	{"cisco", "Cisco"}, {"ubiquiti", "Ubiquiti"}, {"routerboard", "MikroTik"}, {"mikrotik", "MikroTik"},
	{"aruba", "Aruba"}, {"canon", "Canon"}, {"seiko epson", "Epson"}, {"brother", "Brother"},
	{"xerox", "Xerox"}, {"motorola", "Motorola"}, {"shelly", "Shelly"}, {"allterco", "Shelly"},
	{"raspberry pi", "Raspberry Pi"}, {"dell", "Dell"}, {"lenovo", "Lenovo"}, {"asustek", "ASUS"},
	{"oneplus", "OnePlus"}, {"guangdong oppo", "OPPO"}, {"vivo mobile", "vivo"}, {"realme", "realme"},
	{"nokia", "Nokia"}, {"tp-link", "TP-Link"}, {"netgear", "NETGEAR"}, {"synology", "Synology"},
	{"zte", "ZTE"}, {"juniper", "Juniper"}, {"fortinet", "Fortinet"}, {"polycom", "Poly"},
	{"yealink", "Yealink"}, {"grandstream", "Grandstream"}, {"avaya", "Avaya"}, {"axis", "Axis"},
	{"hangzhou hikvision", "Hikvision"}, {"zhejiang dahua", "Dahua"}, {"ring", "Ring"},
	{"nest labs", "Google"}, {"bose", "Bose"}, {"philips", "Philips"}, {"signify", "Philips"},
	{"tesla", "Tesla"}, {"garmin", "Garmin"}, {"fitbit", "Fitbit"}, {"zebra", "Zebra"},
	{"honeywell", "Honeywell"}, {"ricoh", "Ricoh"}, {"kyocera", "Kyocera"}, {"lexmark", "Lexmark"},
	{"konica minolta", "Konica Minolta"}, {"sharp", "Sharp"}, {"panasonic", "Panasonic"},
	{"vizio", "VIZIO"}, {"tcl", "TCL"}, {"hisense", "Hisense"}, {"valve", "Valve"},
}

func deviceMaker(org string) string {
	o := strings.ToLower(org)
	for _, m := range deviceMakers {
		if o == m.prefix || strings.HasPrefix(o, m.prefix+" ") {
			return m.maker
		}
	}
	return ""
}
