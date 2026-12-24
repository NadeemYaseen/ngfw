// Package devclass classifies client devices from passive evidence (TEL-07, ADR-0100): the host
// name a device gave DHCP, the HTTP user agents seen from its address, the applications it used
// and its MAC address. The rules are Gencore's own; no third-party fingerprint database is used.
package devclass

import (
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
)

// Evidence is what is known about one client.
type Evidence struct {
	Hostname   string
	MAC        string
	UserAgents []string
	Apps       []string // application names (nDPI, "TLS.AppleiCloud" or "AppleiCloud")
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
	}
	var nType int
	res.Type, nType = types.best()
	res.OS, _ = oses.best()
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
