package routers

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Snippet is configuration to enter on another device.
type Snippet struct {
	Title string `json:"title"`
	// Where says what it is entered on and what to look out for.
	Where string `json:"where"`
	Text  string `json:"text"`
}

// Placeholders stand for what only the administrator has: secrets are never shown again.
const (
	PasswordPlaceholder = "<API-PASSWORD>"
	SecretPlaceholder   = "<RADIUS-SECRET>"
)

// Target is how a router reaches Central.
type Target struct {
	Address netip.Addr
	Syslog  int
	NetFlow int
	RADIUS  int
}

var reWord = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func word(s, instead string) string {
	if reWord.MatchString(s) {
		return s
	}
	return instead
}

// Snippets generates the configuration for what r is set to send. Ports of 0 are not received.
func Snippets(name, address, maker, apiUser string, api, apiTLS, radius bool, t Target) []Snippet {
	var out []Snippet
	name = word(name, "router")
	to := t.Address.String()
	if maker == "mikrotik" {
		if t.Syslog != 0 {
			out = append(out, Snippet{"MikroTik: log the translations", "In a terminal of the router. CGNAT is the address list with your subscribers' private ranges; use the name of yours. " +
				"RouterOS logs only the start of a connection. Logging every connection costs processor time on the router: watch its load.",
				fmt.Sprintf(`/system logging action add name=ipdr target=remote remote=%s remote-port=%d remote-log-format=syslog
/system logging add topics=firewall action=ipdr
/ip firewall filter
add chain=forward action=log connection-state=new protocol=tcp src-address-list=CGNAT comment="IPDR"
add chain=forward action=log connection-state=new protocol=udp src-address-list=CGNAT comment="IPDR"
# Move both rules above the rules that accept or fasttrack this traffic:
/ip firewall filter print where comment="IPDR"
`, to, t.Syslog)})
		}
		if t.NetFlow != 0 {
			out = append(out, Snippet{"MikroTik: or send NAT events by IPFIX", "Instead of the firewall log, on versions whose traffic flow has the nat-events setting. " +
				"It costs the router less and also tells when a translation ended. Not yet tried by us on a real router: check that records arrive before you remove the log rules.",
				fmt.Sprintf(`/ip traffic-flow set enabled=yes interfaces=all nat-events=yes
/ip traffic-flow target add dst-address=%s port=%d version=ipfix
`, to, t.NetFlow)})
		}
	}
	if api {
		svc, port := "api", 8728
		if apiTLS {
			svc, port = "api-ssl", 8729
		}
		cert := ""
		if apiTLS {
			cert = `# The TLS service needs a certificate; this makes one:
/certificate add name=ipdr-api common-name=ipdr-api days-valid=3650
/certificate sign ipdr-api
/ip service set api-ssl certificate=ipdr-api
`
		}
		out = append(out, Snippet{"MikroTik: let Central read the users", "In a terminal of the router. The user can only read. Put the password you entered in Central in place of " + PasswordPlaceholder + ". " +
			"The address list of /ip service replaces the present one: if others use this service, add their addresses.",
			fmt.Sprintf(`/user group add name=ipdr-read policy=read,api comment="IPDR"
/user add name=%s group=ipdr-read password="%s" address=%s comment="IPDR"
%s/ip service print where name=%s
/ip service set %s address=%s port=%d disabled=no
# If the input chain drops by default, allow Central above that rule:
/ip firewall filter add chain=input action=accept protocol=tcp dst-port=%d src-address=%s comment="IPDR API"
`, word(apiUser, "ipdr"), PasswordPlaceholder, to, cert, svc, svc, to, port, port, to)})
	}
	if maker == "juniper" && t.Syslog != 0 {
		out = append(out, Snippet{"Juniper MX (Next Gen Services, MX-SPC3): log the translations", "In operational mode. Replace SERVICE-SET with each CGNAT service set, RULE-SET and RULE with each of its source NAT rules. " +
			"The configuration rolls back after 10 minutes unless you enter commit again.",
			fmt.Sprintf(`configure
set services service-set SERVICE-SET syslog mode stream
set services service-set SERVICE-SET syslog source-address %[1]s
set services service-set SERVICE-SET syslog transport protocol tcp
set services service-set SERVICE-SET syslog stream IPDR severity debug
set services service-set SERVICE-SET syslog stream IPDR category session
set services service-set SERVICE-SET syslog stream IPDR category nat
set services service-set SERVICE-SET syslog stream IPDR host %[2]s
set services service-set SERVICE-SET syslog stream IPDR host port %[3]d
set services service-set SERVICE-SET syslog stream IPDR host log-tag %[4]s
set services nat source rule-set RULE-SET rule RULE then syslog
commit check
commit confirmed 10
`, address, to, t.Syslog, name)},
			Snippet{"Juniper SRX: log the translations", "In operational mode. Every policy that lets subscribers out must log the start and the end of sessions.",
				fmt.Sprintf(`configure
set security log mode stream
set security log format syslog
set security log source-address %[1]s
set security log transport protocol tcp
set security log stream IPDR host %[2]s
set security log stream IPDR host port %[3]d
set security log stream IPDR category all
set security policies from-zone ZONE-IN to-zone ZONE-OUT policy POLICY then log session-init session-close
commit check
commit confirmed 10
`, address, to, t.Syslog)})
	}
	if maker == "" && t.NetFlow != 0 {
		out = append(out, Snippet{"Any router: IPFIX or NetFlow v9 with NAT events", "On the router's export settings.",
			fmt.Sprintf("Collector: %s, UDP port %d\nRecords:   NAT events (RFC 8158): natEvent, source address and port before and after translation, destination, protocol\nSampling:  none, every translation is needed\n", to, t.NetFlow)})
	}
	if radius && t.RADIUS != 0 {
		out = append(out, Snippet{"FreeRADIUS: copy the accounting to Central", "On your RADIUS server, if the access servers send their accounting to one. Put the secret you entered in Central in place of " + SecretPlaceholder + ". " +
			"Do not enter Central as a second accounting server on the access server: it would then get only part of the messages.",
			fmt.Sprintf(`# proxy.conf
home_server ipdr {
    type = acct
    ipaddr = %s
    port = %d
    secret = %s
}
home_server_pool ipdr {
    type = fail-over
    home_server = ipdr
}
realm ipdr {
    acct_pool = ipdr
}

# sites-enabled/default, at the end of accounting { }
update control {
    &Replicate-To-Realm := "ipdr"
}
replicate
`, to, t.RADIUS, SecretPlaceholder)},
			Snippet{"Or directly from the access server", "Only where no other accounting server is in use.",
				fmt.Sprintf("RADIUS accounting server: %s, UDP port %d\nInterim updates:          every 5 to 15 minutes\nMust be included:         User-Name, Framed-IP-Address, Acct-Session-Id, Calling-Station-Id\n", to, t.RADIUS)})
	}
	return out
}

// Port is the port of a listen address, 0 for none.
func Port(addr string) int {
	i := strings.LastIndexByte(addr, ':')
	if addr == "" || i < 0 {
		return 0
	}
	n := 0
	_, _ = fmt.Sscan(addr[i+1:], &n)
	return n
}
