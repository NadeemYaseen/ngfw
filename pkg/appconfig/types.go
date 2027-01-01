package appconfig

import (
	"net/netip"
	"time"

	"github.com/gencore/ngfw/pkg/policy"
)

// SchemaVersion is the current version of the appliance configuration document format.
// Bump it together with a migration in agent/internal/configstore/migrations.go.
const SchemaVersion = 1

// Config is the complete configuration of one appliance.
type Config struct {
	SchemaVersion int            `json:"schema_version" jsonschema:"required,minimum=1,description=Configuration document format version"`
	Metadata      Metadata       `json:"metadata"`
	System        System         `json:"system" jsonschema:"required"`
	Network       Network        `json:"network"`
	Policy        *policy.Policy `json:"policy,omitempty" jsonschema:"description=Security policy (zones\\, objects\\, rules\\, NAT); see pkg/policy"`
	VPN           VPN            `json:"vpn"`
	Security      Security       `json:"security"`
	HA            HA             `json:"ha"`
	Telemetry     Telemetry      `json:"telemetry"`
	Identity      *Identity      `json:"identity,omitempty" jsonschema:"description=Where the appliance learns which user is at which address (rules with users)"`
}

// Identity configures where the appliance learns which user is at which address, for rules
// with users (ADR-0050).
type Identity struct {
	RADIUSAccounting *RADIUSAccounting `json:"radius_accounting,omitempty"`
	// Users and Groups are the network user directory (ADR-0091): people who connect by VPN,
	// PPPoE or a portal; not administrators of the appliance.
	Users  []NetworkUser  `json:"users,omitempty" jsonschema:"description=Network users (VPN\\, PPPoE\\, portal): not administrators"`
	Groups []NetworkGroup `json:"groups,omitempty"`
	// AccessControl keeps unknown devices of some zones restricted until they are approved or
	// their user logs in at the captive portal (FW-15, ADR-0112).
	AccessControl *AccessControl `json:"access_control,omitempty"`
	// LDAP is an LDAP or Active Directory directory: the groups of logged-in users, and
	// passwords at the portal and the OpenVPN server (ADR-0152).
	LDAP *LDAP `json:"ldap,omitempty" jsonschema:"description=LDAP or Active Directory: groups of logged-in users\\, and portal and OpenVPN passwords (ADR-0152)"`
}

// LDAP is a directory server (ADR-0152).
type LDAP struct {
	Servers []string `json:"servers" jsonschema:"required,minItems=1,maxItems=4,description=ldaps:// or ldap:// URLs (ldap:// needs start_tls)\\, tried in order"`
	// StartTLS upgrades an ldap:// connection; plain LDAP is refused.
	StartTLS bool `json:"start_tls,omitempty" jsonschema:"description=Upgrade ldap:// connections with StartTLS (required for ldap://)"`
	// CA is PEM certificates the servers' certificates chain to; empty: the system's roots.
	CA           string `json:"ca,omitempty" jsonschema:"description=PEM certificate(s) of the servers' certificate authority; empty: the system's roots"`
	BindDN       string `json:"bind_dn" jsonschema:"required,description=DN of the (read-only) service account that searches"`
	BindPassword string `json:"bind_password" jsonschema:"required,description=secret:// reference to the service account's password"`
	BaseDN       string `json:"base_dn" jsonschema:"required,description=Where users and groups are searched"`
	// UserAttribute is matched against login names: sAMAccountName (Active Directory) or uid.
	UserAttribute string `json:"user_attribute,omitempty" jsonschema:"description=Attribute matched against login names (default sAMAccountName; uid for OpenLDAP)"`
	UserFilter    string `json:"user_filter,omitempty" jsonschema:"description=Extra LDAP filter for users (default (objectClass=person))"`
	// Nested adds the groups of the user's groups (Active Directory's matching rule in chain).
	Nested bool `json:"nested,omitempty" jsonschema:"description=Include nested groups (Active Directory)"`
	// Refresh is how long a user's groups are kept before they are looked up again.
	Refresh Duration `json:"refresh,omitempty" jsonschema:"description=How long groups are kept before they are looked up again (default 15m\\, 1m to 24h)"`
}

// LDAP defaults (ADR-0152).
const (
	LDAPDefaultUserAttribute = "sAMAccountName"
	LDAPDefaultUserFilter    = "(objectClass=person)"
	LDAPDefaultRefresh       = 15 * time.Minute
)

// Attribute is the login-name attribute, with its default.
func (l *LDAP) Attribute() string {
	if l.UserAttribute == "" {
		return LDAPDefaultUserAttribute
	}
	return l.UserAttribute
}

// Filter is the user filter, with its default.
func (l *LDAP) Filter() string {
	if l.UserFilter == "" {
		return LDAPDefaultUserFilter
	}
	return l.UserFilter
}

// RefreshInterval is Refresh with its default.
func (l *LDAP) RefreshInterval() time.Duration {
	if l.Refresh <= 0 {
		return LDAPDefaultRefresh
	}
	return l.Refresh.Std()
}

// AccessControl is network access control (ADR-0112).
type AccessControl struct {
	Zones []string `json:"zones" jsonschema:"required,minItems=1,description=Zones whose clients are controlled"`
	// Mode: approval (an operator approves devices), portal (users log in) or both.
	Mode string `json:"mode,omitempty" jsonschema:"enum=approval,enum=portal,enum=approval_or_portal,default=approval_or_portal"`
	// Exempt are address objects never restricted (MAC objects of printers, servers).
	Exempt []string       `json:"exempt,omitempty" jsonschema:"description=Address objects (MAC\\, host or network) never restricted"`
	Portal *CaptivePortal `json:"portal,omitempty"`
}

// Access control modes.
const (
	AccessApproval         = "approval"
	AccessPortal           = "portal"
	AccessApprovalOrPortal = "approval_or_portal"
)

// AccessMode is the mode with its default.
func (a *AccessControl) AccessMode() string {
	if a == nil || a.Mode == "" {
		return AccessApprovalOrPortal
	}
	return a.Mode
}

// PortalAllowed reports whether users may log in at the portal.
func (a *AccessControl) PortalAllowed() bool {
	m := a.AccessMode()
	return a != nil && (m == AccessPortal || m == AccessApprovalOrPortal)
}

// CaptivePortal configures the login page and who may log in (ADR-0112 §1).
type CaptivePortal struct {
	Title   string `json:"title,omitempty" jsonschema:"maxLength=80,description=Heading of the page; default Network access"`
	Message string `json:"message,omitempty" jsonschema:"maxLength=2000,description=Text shown on the page"`
	// Terms, when set, must be accepted to log in.
	Terms string `json:"terms,omitempty" jsonschema:"maxLength=8000,description=Terms of use the user must accept"`
	// SessionMinutes is how long a login lasts (default 480).
	SessionMinutes int `json:"session_minutes,omitempty" jsonschema:"minimum=5,maximum=43200,default=480"`
	// DirectoryGroups admit directory users (identity.users) whose services include portal; "*"
	// admits every such user. Empty: directory users cannot log in.
	DirectoryGroups []string `json:"directory_groups,omitempty" jsonschema:"description=Network user groups admitted (* = all network users)"`
	// RADIUS servers check other users (PAP), tried in order.
	RADIUS []RADIUSServer `json:"radius,omitempty" jsonschema:"maxItems=2"`
}

// RADIUSServer is an external RADIUS authentication server (portal and OpenVPN logins, PAP).
type RADIUSServer struct {
	Address string `json:"address" jsonschema:"required,description=IP address"`
	Port    int    `json:"port,omitempty" jsonschema:"minimum=1,maximum=65535,description=Default 1812"`
	Secret  string `json:"secret" jsonschema:"required,description=secret:// reference to the shared secret"`
}

// SessionLength is the portal login lifetime.
func (p *CaptivePortal) SessionLength() time.Duration {
	if p == nil || p.SessionMinutes == 0 {
		return 8 * time.Hour
	}
	return time.Duration(p.SessionMinutes) * time.Minute
}

// NetworkUser is one user of the directory (ADR-0091).
type NetworkUser struct {
	Name string `json:"name" jsonschema:"required,pattern=^[A-Za-z0-9._@-]{1\\,64}$"`
	// Password is a secret:// reference: CHAP and MS-CHAPv2 need the clear text, so it is kept
	// in the secret store, never in the configuration.
	Password    string   `json:"password" jsonschema:"required,description=secret:// reference"`
	Groups      []string `json:"groups,omitempty" jsonschema:"description=Names from identity.groups"`
	Disabled    bool     `json:"disabled,omitempty"`
	Expires     string   `json:"expires,omitempty" jsonschema:"format=date-time,description=RFC 3339 time after which the user cannot connect"`
	Services    []string `json:"services,omitempty" jsonschema:"description=Methods the user may use: vpn\\, pppoe\\, portal; empty means all"`
	Description string   `json:"description,omitempty"`
	// PPPoEProfile names the PPPoE server profile the user dials in with (default the
	// server's), PPPoEAddress a static IPv4 address for their session (ADR-0092 §6).
	PPPoEProfile string `json:"pppoe_profile,omitempty" jsonschema:"description=PPPoE server profile; default the server's default profile"`
	PPPoEAddress string `json:"pppoe_address,omitempty" jsonschema:"description=Static IPv4 address of the user's PPPoE session"`
}

// NetworkGroup is a group of network users; firewall rules and queues can name it.
type NetworkGroup struct {
	Name        string `json:"name" jsonschema:"required,pattern=^[A-Za-z0-9._-]{1\\,64}$"`
	Description string `json:"description,omitempty"`
}

// Network user services (ADR-0091).
const (
	ServiceVPN    = "vpn"
	ServicePPPoE  = "pppoe"
	ServicePortal = "portal"
)

// RADIUSAccounting receives RADIUS accounting (RFC 2866) from Wi-Fi controllers, VPN gateways
// and 802.1X switches: Start and Interim-Update say a user is at an address, Stop ends it.
type RADIUSAccounting struct {
	// Port is the UDP port on the appliance's data-plane addresses (default 1813).
	Port int `json:"port,omitempty" jsonschema:"minimum=1,maximum=65535,default=1813"`
	// Clients may send accounting; anything else is dropped.
	Clients []RADIUSClient `json:"clients" jsonschema:"required,minItems=1"`
	// SessionTimeout ends a login that no Start or Interim-Update renewed (default 12h), so a
	// lost Stop does not keep a user on an address.
	SessionTimeout Duration `json:"session_timeout,omitempty" jsonschema:"description=e.g. 12h"`
}

// RADIUSClient is one sender of accounting and its shared secret.
type RADIUSClient struct {
	Address     string `json:"address" jsonschema:"required,description=IP address or CIDR of the controller or gateway"`
	Secret      string `json:"secret" jsonschema:"required,description=secret:// reference to the shared secret"`
	Description string `json:"description,omitempty"`
}

// Metadata records who produced this document and why. The store fills CreatedAt on commit.
type Metadata struct {
	Author    string    `json:"author,omitempty" jsonschema:"description=User or system that produced the document"`
	Source    string    `json:"source,omitempty" jsonschema:"enum=ui,enum=api,enum=central,enum=cli,enum=system,enum=ha-sync,description=Channel the document came from"`
	Message   string    `json:"message,omitempty" jsonschema:"maxLength=512,description=Commit message"`
	CreatedAt time.Time `json:"created_at,omitzero"`
}

// ---------------------------------------------------------------------------------------------
// System

// System holds appliance-wide settings.
type System struct {
	Hostname   string      `json:"hostname" jsonschema:"required,pattern=^[a-zA-Z0-9]([a-zA-Z0-9-]{0\\,61}[a-zA-Z0-9])?$"`
	Domain     string      `json:"domain,omitempty" jsonschema:"description=DNS domain of the appliance"`
	Timezone   string      `json:"timezone,omitempty" jsonschema:"default=UTC,description=IANA time zone name"`
	NTP        NTP         `json:"ntp"`
	DNSClient  DNSClient   `json:"dns_client"`
	AdminUsers []AdminUser `json:"admin_users" jsonschema:"required,description=Local management users; at least one admin"`
	API        API         `json:"api"`
	Logging    Logging     `json:"logging"`
	// Notifications mail the administrators about health, VPN and critical IDS events (AGT-12).
	Notifications Notifications `json:"notifications,omitzero"`
	// SNMP is read-only SNMP monitoring (ENG-06, ADR-0080).
	SNMP *SNMP `json:"snmp,omitempty"`
	// Updates is the update server of an appliance not managed by Central (ADR-0085).
	Updates           *UpdateServer `json:"updates,omitempty"`
	HWProfileOverride string        `json:"hw_profile_override,omitempty" jsonschema:"enum=,enum=EDGE-8,enum=ENT-24,enum=DC-64,enum=VIRT,description=Force a hardware profile instead of auto-detection"`
}

// UpdateServer is where an appliance not managed by Central looks for signed updates
// (ADR-0085): a mirror of Gencore's TUF repository. GeoIP data installs by itself; GencoreOS
// releases wait for an administrator.
type UpdateServer struct {
	Server  string `json:"server,omitempty" jsonschema:"description=Base URL of the update mirror (https://; http:// only for a private address); empty: no checks"`
	Channel string `json:"channel,omitempty" jsonschema:"enum=,enum=stable,enum=beta,default=stable"`
}

// SNMP is the appliance's read-only SNMP agent (ADR-0080): net-snmp in the host's namespace,
// reached through the management filter, with IF-MIB served from the data plane's counters.
type SNMP struct {
	Enabled  bool   `json:"enabled,omitempty"`
	Location string `json:"location,omitempty" jsonschema:"maxLength=255,description=sysLocation"`
	Contact  string `json:"contact,omitempty" jsonschema:"maxLength=255,description=sysContact"`
	// Communities are SNMPv2c read-only communities, each limited to source networks.
	Communities []SNMPCommunity `json:"communities,omitempty"`
	// Users are SNMPv3 users with authentication and privacy (authPriv).
	Users []SNMPUser `json:"users,omitempty"`
}

// SNMPCommunity is an SNMPv2c read-only community.
type SNMPCommunity struct {
	Community string   `json:"community" jsonschema:"required,description=secret:// reference to the community string"`
	Sources   []string `json:"sources" jsonschema:"required,minItems=1,description=Networks or addresses of the monitoring systems allowed to use the community"`
}

// SNMPUser is an SNMPv3 user (USM, authPriv with AES-128).
type SNMPUser struct {
	Name            string `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_.-]{1\\,32}$"`
	Auth            string `json:"auth,omitempty" jsonschema:"enum=sha,enum=sha256,enum=sha512,default=sha256"`
	AuthPassword    string `json:"auth_password" jsonschema:"required,description=secret:// reference; 8 characters or more"`
	PrivacyPassword string `json:"privacy_password" jsonschema:"required,description=secret:// reference (AES-128); 8 characters or more"`
}

// Notifications configures e-mail notifications of the appliance (AGT-12, ADR-0044).
type Notifications struct {
	Email *EmailNotifications `json:"email,omitempty"`
	// Events selects what is mailed; empty means all of them.
	Events []string `json:"events,omitempty" jsonschema:"description=health (readiness checks fail or recover)\\, vpn (IPsec connections go down or up)\\, ids (critical IDS alerts)\\, network (a data port loses its link\\, or a BGP session or a multi-WAN link goes down)\\, subscribers (PPPoE users reach a quota or enter notice mode)\\, l2 (critical ARP-spoofing and loop alerts)\\, license (the licence is about to expire or has expired\\, or the evaluation ends)\\, ipdr (a case is nearly due or overdue); empty = all"`
	// IDSSeverity mails IDS alerts of this Suricata severity or more severe (1 = critical only).
	IDSSeverity int `json:"ids_severity,omitempty" jsonschema:"minimum=1,maximum=3,default=1"`
}

// EmailNotifications is the SMTP server and the recipients.
type EmailNotifications struct {
	Host     string   `json:"host" jsonschema:"required"`
	Port     int      `json:"port" jsonschema:"required,minimum=1,maximum=65535"`
	TLS      string   `json:"tls,omitempty" jsonschema:"enum=starttls,enum=implicit,enum=none,default=starttls"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty" jsonschema:"description=secret:// reference"`
	From     string   `json:"from" jsonschema:"required"`
	To       []string `json:"to" jsonschema:"required,minItems=1"`
}

// NotificationEvents are the kinds of notification.
var NotificationEvents = []string{"health", "vpn", "ids", "network", "subscribers", "l2", "license", "ipdr"}

// NTP configures time synchronisation (chrony).
type NTP struct {
	Servers []string `json:"servers,omitempty" jsonschema:"description=NTP server IPs or hostnames"`
}

// DNSClient configures the appliance's own resolver settings (not the DNS service it offers).
type DNSClient struct {
	Servers       []string `json:"servers,omitempty"`
	SearchDomains []string `json:"search_domains,omitempty"`
}

// Role is a management role.
type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleAuditor  Role = "auditor"
	// RoleIPDR works on subscriber lookups and their cases, and on nothing else (ADR-0183).
	RoleIPDR Role = "ipdr"
)

// AdminUser is a local management account.
type AdminUser struct {
	Name         string   `json:"name" jsonschema:"required,pattern=^[a-z_][a-z0-9_-]{0\\,31}$"`
	Role         Role     `json:"role" jsonschema:"required,enum=admin,enum=operator,enum=auditor,enum=ipdr,description=ipdr: only the IPDR portal (subscriber lookups and cases)"`
	PasswordHash string   `json:"password_hash,omitempty" jsonschema:"description=Argon2id/bcrypt hash or a secret:// reference"`
	SSHKeys      []string `json:"ssh_keys,omitempty" jsonschema:"description=authorized_keys lines (console/SSH is disabled by default)"`
	Disabled     bool     `json:"disabled,omitempty"`
}

// API configures the local management plane endpoint.
type API struct {
	HTTPSPort    int      `json:"https_port,omitempty" jsonschema:"minimum=1,maximum=65535,default=443"`
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty" jsonschema:"description=Source prefixes allowed to reach the management API; empty = any source on management interfaces"`
	TLSCert      string   `json:"tls_cert,omitempty" jsonschema:"description=secret:// reference to a PEM certificate+key; empty = self-signed"`
	SessionTTL   Duration `json:"session_ttl,omitempty" jsonschema:"description=UI/API session lifetime (e.g. 12h)"`
	// RequireAdminMFA forces admins to enrol a TOTP authenticator: until they do, their sessions
	// can only reach the enrolment endpoints.
	RequireAdminMFA bool `json:"require_admin_mfa,omitempty" jsonschema:"description=Admins must use a TOTP second factor; admins without one can only enrol"`
	// HostServices are other services on the appliance's host that the management filter keeps
	// open (ADR-0070), e.g. a monitoring agent; the API and SSH are open already.
	HostServices []HostService `json:"host_services,omitempty" jsonschema:"description=Other services on the appliance host that stay reachable (the API and SSH are already); everything else addressed to the host is dropped"`
}

// HostService is a service on the appliance host reachable through the management filter.
type HostService struct {
	Name     string   `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_-]{1\\,32}$"`
	Protocol string   `json:"protocol" jsonschema:"required,enum=tcp,enum=udp"`
	Ports    []int    `json:"ports" jsonschema:"required,minItems=1"`
	Sources  []string `json:"sources,omitempty" jsonschema:"description=Source prefixes allowed; empty = system.api.allowed_cidrs\\, or any when that is empty"`
}

// Logging configures remote log forwarding.
type Logging struct {
	Remote []SyslogTarget `json:"remote,omitempty"`
}

// SyslogTarget is one remote syslog/SIEM destination.
type SyslogTarget struct {
	Address  string `json:"address" jsonschema:"required,description=host:port"`
	Protocol string `json:"protocol,omitempty" jsonschema:"enum=udp,enum=tcp,enum=tls,default=udp"`
	Format   string `json:"format,omitempty" jsonschema:"enum=rfc5424,enum=cef,enum=json,default=rfc5424"`
	// NATEvents also forwards every NAT session create/delete (ADR-0039): high volume, so only
	// to targets that keep the NAT log (a SIEM or log archive).
	NATEvents bool `json:"nat_events,omitempty" jsonschema:"description=Also forward NAT session create/delete events (high volume; ADR-0039)"`
}

// ---------------------------------------------------------------------------------------------
// Network

// Network holds all L2/L3 and network-service configuration.
type Network struct {
	Interfaces   []Interface   `json:"interfaces,omitempty" jsonschema:"description=Physical (or virtual NIC) interfaces"`
	VLANs        []VLAN        `json:"vlans,omitempty"`
	Bonds        []Bond        `json:"bonds,omitempty"`
	Bridges      []Bridge      `json:"bridges,omitempty"`
	PPPoE        []PPPoE       `json:"pppoe,omitempty" jsonschema:"description=PPPoE client interfaces: the appliance dials an ISP (DP-13\\, ADR-0051); at most one"`
	PPPoEServer  *PPPoEServer  `json:"pppoe_server,omitempty" jsonschema:"description=PPPoE server: clients on LAN interfaces dial in with network users (DP-17\\, ADR-0092)"`
	Shapers      []Shaper      `json:"shapers,omitempty" jsonschema:"description=Shaped interfaces: upload and download below the line rate with priority classes (DP-12\\, ADR-0059)"`
	MultiWAN     MultiWAN      `json:"multi_wan" jsonschema:"description=Several Internet links: connections spread over them and move off a link that fails (DP-18\\, ADR-0073)"`
	VRFs         []VRF         `json:"vrfs,omitempty"`
	StaticRoutes []StaticRoute `json:"static_routes,omitempty"`
	Routing      Routing       `json:"routing"`
	DHCP         DHCP          `json:"dhcp"`
	// RouterAdverts serve IPv6 clients on the LAN (DP-06, ADR-0074).
	RouterAdverts []RouterAdvert `json:"router_advertisements,omitempty" jsonschema:"description=IPv6 router advertisements: clients on these interfaces get the appliance as their IPv6 router\\, addresses by SLAAC and DNS servers (RFC 8106) (DP-06\\, ADR-0074)"`
	DNS           DNSService     `json:"dns"`
	// LLDP announces the appliance to switches on the listed ports (ENG-06, ADR-0076).
	LLDP *LLDP `json:"lldp,omitempty" jsonschema:"description=LLDP: the appliance announces itself (hostname\\, port\\, management address) on these ports and lists its neighbours (ENG-06\\, ADR-0076)"`
}

// LLDP configures the Link Layer Discovery Protocol.
type LLDP struct {
	Interfaces []string `json:"interfaces" jsonschema:"required,minItems=1,description=Physical interfaces (NICs) that send and receive LLDP"`
}

// LLDP timers (IEEE 802.1AB defaults: every 30 s, neighbours kept 4 intervals).
const (
	LLDPTxInterval = 30
	LLDPTxHold     = 4
)

// RouterAdvert sends IPv6 router advertisements on one interface (ADR-0074).
type RouterAdvert struct {
	Interface string `json:"interface" jsonschema:"required,description=Interface with an IPv6 address"`
	// Mode: slaac lets clients form addresses in the interface's /64 prefixes; router-only
	// announces the router and on-link prefixes for clients with static addresses.
	Mode RAMode `json:"mode,omitempty" jsonschema:"enum=slaac,enum=router-only,enum=dhcpv6,enum=assisted,default=slaac,description=slaac: clients form their own addresses in the interface's /64 prefixes; router-only: clients keep static addresses and learn the router; dhcpv6: addresses from the DHCPv6 server only; assisted: SLAAC and DHCPv6 addresses"`
	// Prefixes advertised; empty = the interface's IPv6 prefixes.
	Prefixes []string `json:"prefixes,omitempty" jsonschema:"description=IPv6 prefixes to advertise (each inside an interface address's prefix); default = the interface's prefixes"`
	// DNS servers (RDNSS); empty = the interface's IPv6 address when the resolver listens there.
	DNS []string `json:"dns,omitempty" jsonschema:"maxItems=3,description=IPv6 DNS servers announced (RFC 8106); default = this appliance if the resolver listens on the interface"`
	// SearchDomains (DNSSL).
	SearchDomains []string `json:"search_domains,omitempty" jsonschema:"maxItems=4"`
	Priority      RAPref   `json:"priority,omitempty" jsonschema:"enum=low,enum=medium,enum=high,default=medium,description=Default router preference (RFC 4191)"`
	// Interval is the longest time between unsolicited advertisements (RFC 4861 MaxRtrAdvInterval).
	Interval Duration `json:"interval,omitempty" jsonschema:"description=Longest time between advertisements\\, 4s to 1800s; default 600s"`
}

// RAMode is how clients configure themselves from a router advertisement.
type RAMode string

// Router advertisement modes.
const (
	RASLAAC      RAMode = "slaac"
	RARouterOnly RAMode = "router-only"
	// RADHCPv6 sets the managed flag and clears the prefixes' autonomous flag: addresses come
	// from network.dhcp.server6 only (ADR-0078).
	RADHCPv6 RAMode = "dhcpv6"
	// RAAssisted sets the managed flag and keeps SLAAC: clients may hold both kinds.
	RAAssisted RAMode = "assisted"
)

// RAPref is the default router preference (RFC 4191).
type RAPref string

// Router preferences.
const (
	RAPrefLow    RAPref = "low"
	RAPrefMedium RAPref = "medium"
	RAPrefHigh   RAPref = "high"
)

// RA interval bounds and default (RFC 4861 §6.2.1).
const (
	RAIntervalMin     = 4 * time.Second
	RAIntervalMax     = 1800 * time.Second
	RAIntervalDefault = 600 * time.Second
)

// MultiWAN spreads new Internet connections over several links and moves them off a link that
// fails; each connection keeps its link (ADR-0073). Policy routes are the policy document's
// wan_rules.
type MultiWAN struct {
	Links []WANLink `json:"links,omitempty" jsonschema:"maxItems=8,description=The Internet links (up to 8)"`
	// IPv6Prefix is the prefix the LANs are numbered from (ADR-0171): IPv6 connections are
	// spread over the links with an ipv6_prefix, translated into each link's prefix where it
	// differs (NPTv6). Empty: IPv6 follows the main table's default route, not the links.
	IPv6Prefix string `json:"ipv6_prefix,omitempty" jsonschema:"description=The IPv6 prefix the LANs are numbered from (/16 to /64): one link's own prefix or a unique local prefix. IPv6 connections then use the links with an ipv6_prefix of the same length\\, translated into it (NPTv6). Empty: IPv6 does not use the links"`
}

// MaxWANLinks bounds network.multi_wan.links (gdpi's link table).
const MaxWANLinks = 8

// WANTableBase starts the routing tables of the multi-WAN links ("GW", then 16 bits); VRFs may
// not use table ids from it to WANTableBase+0xffff.
const WANTableBase = 0x47570000

// ReservedTableBase starts the tables the appliance keeps for itself: the flow-export link's
// and the TLS inspection proxy's (ADR-0029, ADR-0181).
const ReservedTableBase = 0xfffffff0

// WANLink is one Internet link.
type WANLink struct {
	Name string `json:"name" jsonschema:"required,description=Name of the link (a letter\\, then up to 31 letters\\, digits\\, _ or -)"`
	// Interface is a routed interface of the main routing table.
	Interface string `json:"interface" jsonschema:"required,description=Its interface: physical\\, VLAN\\, bond or PPPoE\\, in the main routing table"`
	// Gateway is the next hop to the ISP; empty: the DHCP lease's router or the PPPoE peer.
	Gateway string `json:"gateway,omitempty" jsonschema:"description=IPv4 gateway; empty on a DHCP or PPPoE interface: the one the ISP gives"`
	// IPv6Gateway is the IPv6 next hop (ADR-0171); empty: the router that advertises a default
	// route on the interface (router advertisements). A link-local address is reached on the
	// link's interface.
	IPv6Gateway string `json:"ipv6_gateway,omitempty" jsonschema:"description=IPv6 gateway; empty: the router that advertises itself on the interface"`
	// IPv6Prefix is the prefix the ISP routes to the link (ADR-0171): LAN connections that leave
	// by this link are translated into it (NPTv6, RFC 6296) unless they are numbered from it.
	IPv6Prefix string `json:"ipv6_prefix,omitempty" jsonschema:"description=The IPv6 prefix this ISP routes to the link: delegated or routed to it\\, not its on-link prefix. With network.multi_wan.ipv6_prefix\\, IPv6 connections leave by this link translated into it (NPTv6) unless it is that prefix. Empty: IPv6 connections do not use this link"`
	// Weight is the link's share of new connections within its tier; 0: 1.
	Weight int `json:"weight,omitempty" jsonschema:"minimum=1,maximum=100,default=1,description=Share of new connections among the links of its tier"`
	// Tier orders links: the lowest tier with a healthy link carries the traffic; 0: 1.
	Tier        int        `json:"tier,omitempty" jsonschema:"minimum=1,maximum=4,default=1,description=1 for the main links; 2-4 for backups used only when every link of a lower tier is down"`
	Monitor     WANMonitor `json:"monitor" jsonschema:"description=How the link's health is checked"`
	Disabled    bool       `json:"disabled,omitempty" jsonschema:"description=Carry no connections (the link stays configured)"`
	Description string     `json:"description,omitempty"`
}

// LinkWeight is the weight with its default.
func (l WANLink) LinkWeight() int {
	if l.Weight == 0 {
		return 1
	}
	return l.Weight
}

// LinkTier is the tier with its default.
func (l WANLink) LinkTier() int {
	if l.Tier == 0 {
		return 1
	}
	return l.Tier
}

// WANMonitor is a link's health check: ICMP echo through the link to its targets (ADR-0073 §2).
// Zero values take the defaults.
type WANMonitor struct {
	Targets        []string `json:"targets,omitempty" jsonschema:"maxItems=4,description=IPv4 addresses to ping through the link; default the gateway and 1.1.1.1"`
	IntervalMS     int      `json:"interval_ms,omitempty" jsonschema:"minimum=100,maximum=10000,default=500,description=Time between probe rounds"`
	DownAfter      int      `json:"down_after,omitempty" jsonschema:"minimum=1,maximum=60,default=4,description=Rounds lost in a row that take the link down"`
	UpAfter        int      `json:"up_after,omitempty" jsonschema:"minimum=1,maximum=600,default=10,description=Good rounds in a row that bring it back"`
	MaxLossPercent int      `json:"max_loss_percent,omitempty" jsonschema:"minimum=1,maximum=100,default=40,description=Loss over the last 20 rounds that takes the link down"`
	MaxLatencyMS   int      `json:"max_latency_ms,omitempty" jsonschema:"minimum=1,maximum=10000,default=800,description=Average round trip over the last 20 rounds that takes the link down"`
}

// Shaper shapes an interface's traffic slightly below its line's rate, so the queue forms in
// the appliance, where priority classes and flow fairness order it (ADR-0059). Set the rates to
// 85-95% of the line's real rates.
type Shaper struct {
	Interface string `json:"interface" jsonschema:"required,description=A routed interface: physical\\, VLAN\\, bond or PPPoE"`
	// UploadKbps shapes what the interface sends; DownloadKbps what it receives. 0: not shaped.
	UploadKbps   uint32 `json:"upload_kbps,omitempty" jsonschema:"minimum=0,maximum=400000000,description=Rate of the interface's egress in kbit/s (0: not shaped)"`
	DownloadKbps uint32 `json:"download_kbps,omitempty" jsonschema:"minimum=0,maximum=400000000,description=Rate of the interface's ingress in kbit/s (0: not shaped)"`
	// OverheadBytes is counted per packet on top of its IP length; nil: 38 (Ethernet), 46 on
	// PPPoE.
	OverheadBytes *uint16 `json:"overhead_bytes,omitempty" jsonschema:"minimum=0,maximum=256,description=Link bytes per packet beyond the IP packet; default 38 (Ethernet)\\, 46 on PPPoE"`
}

// Overhead returns the per-packet overhead of the shaper (ADR-0059 §1).
func (s Shaper) Overhead(pppoe bool) uint16 {
	switch {
	case s.OverheadBytes != nil:
		return *s.OverheadBytes
	case pppoe:
		return 46
	}
	return 38
}

// MinShaperKbps is the lowest shaped rate.
const MinShaperKbps = 64

// IPConfig is the L3 configuration shared by every interface kind.
type IPConfig struct {
	Description string   `json:"description,omitempty"`
	Disabled    bool     `json:"disabled,omitempty" jsonschema:"description=Administratively down"`
	MTU         int      `json:"mtu,omitempty" jsonschema:"minimum=68,maximum=9216,default=1500"`
	VRF         string   `json:"vrf,omitempty" jsonschema:"description=VRF name; empty = default"`
	Addresses   []string `json:"addresses,omitempty" jsonschema:"description=CIDR addresses (IPv4 and/or IPv6)"`
	DHCPClient  bool     `json:"dhcp_client,omitempty" jsonschema:"description=Obtain an IPv4 address via DHCP"`
	Management  bool     `json:"management,omitempty" jsonschema:"description=Management interface: handled by the host stack\\, never by the data plane\\, carries the API/UI"`
	// IPv6Client takes IPv6 from the ISP on a WAN (DP-06, ADR-0079).
	IPv6Client *IPv6Client `json:"ipv6_client,omitempty" jsonschema:"description=IPv6 from the ISP: default route and SLAAC from its router advertisements\\, optionally a DHCPv6 address and a delegated prefix (ADR-0079)"`
	// IPv6Delegated numbers the interface from a WAN's delegated prefix (ADR-0079).
	IPv6Delegated *IPv6Delegated `json:"ipv6_delegated,omitempty" jsonschema:"description=Take a /64 of the prefix delegated to a WAN (ADR-0079)"`
}

// IPv6Client is the WAN side of IPv6 from the ISP (ADR-0079). Router advertisements always give
// the default route (and SLAAC addresses where the ISP allows them).
type IPv6Client struct {
	// DHCPv6Address asks the ISP for an address (IA_NA).
	DHCPv6Address bool `json:"dhcpv6_address,omitempty" jsonschema:"description=Ask for an IPv6 address by DHCPv6 (IA_NA)"`
	// PrefixDelegation asks for a prefix (IA_PD) for the interfaces with ipv6_delegated.
	PrefixDelegation bool `json:"prefix_delegation,omitempty" jsonschema:"description=Ask for a delegated prefix (IA_PD) for the LAN interfaces"`
}

// IPv6Delegated gives an interface the /64 number SubnetID of the prefix delegated to From.
type IPv6Delegated struct {
	From     string `json:"from" jsonschema:"required,description=WAN interface with ipv6_client.prefix_delegation"`
	SubnetID int    `json:"subnet_id,omitempty" jsonschema:"minimum=0,maximum=65535,description=Which /64 of the delegated prefix: 0 to 255 for a /56\\, 0 to 65535 for a /48"`
}

// Interface is a physical interface (or virtual NIC on VIRT profiles).
type Interface struct {
	Name string `json:"name" jsonschema:"required,pattern=^[a-zA-Z][a-zA-Z0-9_-]{0\\,14}$,description=Logical name (e.g. eth1\\, wan0); mapping to PCI address is in the hardware profile"`
	MAC  string `json:"mac,omitempty" jsonschema:"description=Override MAC address"`
	IPConfig
}

// VLAN is an 802.1Q sub-interface.
type VLAN struct {
	Name   string `json:"name" jsonschema:"required,pattern=^[a-zA-Z][a-zA-Z0-9_.-]{0\\,14}$"`
	Parent string `json:"parent" jsonschema:"required,description=Interface or bond name"`
	ID     int    `json:"id" jsonschema:"required,minimum=1,maximum=4094"`
	IPConfig
}

// BondMode enumerates link aggregation modes.
type BondMode string

const (
	BondLACP         BondMode = "lacp"
	BondActiveBackup BondMode = "active-backup"
	BondXOR          BondMode = "xor"
)

// Bond is a link aggregation group.
type Bond struct {
	Name     string   `json:"name" jsonschema:"required,pattern=^[a-zA-Z][a-zA-Z0-9_-]{0\\,14}$"`
	Mode     BondMode `json:"mode" jsonschema:"required,enum=lacp,enum=active-backup,enum=xor"`
	Members  []string `json:"members" jsonschema:"required,minItems=1,description=Physical interface names"`
	LACPFast bool     `json:"lacp_fast,omitempty" jsonschema:"description=1 s LACPDU rate instead of 30 s"`
	IPConfig
}

// Bridge is an L2 bridge domain with an optional L3 (BVI) address.
type Bridge struct {
	Name    string   `json:"name" jsonschema:"required,pattern=^[a-zA-Z][a-zA-Z0-9_-]{0\\,14}$"`
	Members []string `json:"members" jsonschema:"required,minItems=1,description=Interface\\, VLAN or bond names"`
	// Filtering applies the bridge's zone policy to traffic switched between its members
	// (DP-05, ADR-0176): the zone's own rules (from and to the zone) and its intra-zone action.
	Filtering bool `json:"filtering,omitempty" jsonschema:"description=Filter traffic switched between the members with the bridge zone's own rules and intra-zone action (a filtering bridge)"`
	IPConfig
}

// PPPoE is a PPPoE client interface (DP-13, ADR-0051). The appliance dials the ISP's access
// concentrator over Source; the session it gets is a WAN interface named Name, which zones, NAT,
// routes and services refer to. Its address, peer and DNS servers come from the ISP.
type PPPoE struct {
	Name        string `json:"name" jsonschema:"required,pattern=^[a-zA-Z][a-zA-Z0-9_-]{0\\,11}$,description=Interface name (e.g. pppoe0); at most 12 characters"`
	Source      string `json:"source" jsonschema:"required,description=Interface\\, VLAN or bond that carries the session; it has no addresses of its own"`
	Username    string `json:"username" jsonschema:"required,maxLength=128"`
	Password    string `json:"password" jsonschema:"required,description=secret:// reference to the password (PAP or CHAP)"`
	ServiceName string `json:"service_name,omitempty" jsonschema:"maxLength=64,description=Service name to request; empty = any"`
	ACName      string `json:"ac_name,omitempty" jsonschema:"maxLength=64,description=Access concentrator to accept; empty = the first that answers"`
	MTU         int    `json:"mtu,omitempty" jsonschema:"minimum=576,maximum=1492,default=1492,description=MTU of the session (TCP MSS is clamped to it)"`
	// NoDefaultRoute leaves the default route to static routes or routing protocols.
	NoDefaultRoute bool   `json:"no_default_route,omitempty" jsonschema:"description=Do not install a default route through the session"`
	Description    string `json:"description,omitempty"`
	Disabled       bool   `json:"disabled,omitempty" jsonschema:"description=Do not dial"`
}

// PPPoEServer is the appliance's PPPoE access concentrator (DP-17, ADR-0092). Clients on its
// interfaces dial in as network users (identity.users, ADR-0091) of its directory groups; each
// session takes an address from the user's profile and joins the zone that names the server.
type PPPoEServer struct {
	// Name is the server's interface for zones and rules: the sessions' anchor (ADR-0092 §4).
	Name     string `json:"name" jsonschema:"required,description=Interface name of the server's sessions: zones name it"`
	Disabled bool   `json:"disabled,omitempty"`
	// Interfaces are the LAN interfaces and VLANs clients dial in on.
	Interfaces []string `json:"interfaces" jsonschema:"required,minItems=1,description=Interfaces and VLANs clients dial in on"`
	// Address is the appliance's own address on the sessions (the clients' peer and default
	// DNS server); it is outside every pool.
	Address string `json:"address" jsonschema:"required,description=The appliance's IPv4 address on the sessions"`
	// ServiceName, when set, is the only service the server offers; empty answers any.
	ServiceName string `json:"service_name,omitempty" jsonschema:"pattern=^[A-Za-z0-9._-]{0\\,64}$,description=Service name offered; empty: answer any"`
	// ACName is the access concentrator name clients see (default the hostname).
	ACName string `json:"ac_name,omitempty" jsonschema:"pattern=^[A-Za-z0-9._-]{0\\,64}$"`
	// Auth are the methods offered; default chap and mschapv2 (PAP sends the password in clear).
	Auth []string `json:"auth,omitempty" jsonschema:"description=Authentication methods: pap\\, chap\\, mschapv2; default chap and mschapv2"`
	MTU  int      `json:"mtu,omitempty" jsonschema:"minimum=1280,maximum=1492,description=Session MTU; default 1492"`
	// MaxSessions bounds the concurrent sessions (default 1000).
	MaxSessions int `json:"max_sessions,omitempty" jsonschema:"minimum=1,maximum=8000,description=Concurrent sessions; default 1000"`
	// DirectoryGroups admit the network users who may dial in ("*": every user).
	DirectoryGroups []string `json:"directory_groups" jsonschema:"required,minItems=1,description=Network user groups admitted (* = all network users)"`
	// Profiles give sessions a pool, DNS servers and rates; DefaultProfile applies to users
	// without pppoe_profile.
	Profiles       []PPPoEProfile `json:"profiles" jsonschema:"required,minItems=1"`
	DefaultProfile string         `json:"default_profile" jsonschema:"required"`
	// NoticeAddress, when set, admits expired and blocked users into notice mode: DNS and HTTP
	// lead to a page that says why (ADR-0093 §4). It is the appliance's second address on the
	// sessions, outside every pool.
	NoticeAddress string `json:"notice_address,omitempty" jsonschema:"description=IPv4 address of the notice page for expired and over-quota users; empty: refuse them"`
	// NoticeMessage is shown on the notice page (e.g. how to renew).
	NoticeMessage string `json:"notice_message,omitempty" jsonschema:"maxLength=500,description=Text on the notice page\\, e.g. how to renew"`
	// InterimMinutes is the accounting interim interval (default 5).
	InterimMinutes int `json:"interim_minutes,omitempty" jsonschema:"minimum=1,maximum=60,description=Accounting interim records every N minutes; default 5"`
	// AccountingServers receive RADIUS accounting of every session (ADR-0093 §6).
	AccountingServers []AccountingServer `json:"accounting_servers,omitempty" jsonschema:"maxItems=2,description=External RADIUS accounting servers"`
}

// AccountingServer is an external RADIUS accounting server (RFC 2866).
type AccountingServer struct {
	Address string `json:"address" jsonschema:"required,description=IP address"`
	Port    int    `json:"port,omitempty" jsonschema:"minimum=1,maximum=65535,description=Default 1813"`
	// Secret is a secret:// reference to the shared secret.
	Secret string `json:"secret" jsonschema:"required,description=secret:// reference to the shared secret"`
}

// PPPoEQuota limits a profile's users per day and month (ADR-0093 §1); 0: no limit.
type PPPoEQuota struct {
	DailyMB        uint64 `json:"daily_mb,omitempty" jsonschema:"description=Traffic per day (both directions)\\, MB"`
	MonthlyMB      uint64 `json:"monthly_mb,omitempty" jsonschema:"description=Traffic per month (both directions)\\, MB"`
	DailyMinutes   uint32 `json:"daily_minutes,omitempty" jsonschema:"description=Online minutes per day"`
	MonthlyMinutes uint32 `json:"monthly_minutes,omitempty" jsonschema:"description=Online minutes per month"`
}

// Limited says whether any quota is set.
func (q *PPPoEQuota) Limited() bool {
	return q != nil && (q.DailyMB > 0 || q.MonthlyMB > 0 || q.DailyMinutes > 0 || q.MonthlyMinutes > 0)
}

// Interim is the accounting interim interval.
func (s *PPPoEServer) Interim() time.Duration {
	if s.InterimMinutes > 0 {
		return time.Duration(s.InterimMinutes) * time.Minute
	}
	return 5 * time.Minute
}

// PPPoEProfile is what a PPPoE session gets: an address from the pool, DNS servers and rates.
type PPPoEProfile struct {
	Name string `json:"name" jsonschema:"required,pattern=^[A-Za-z0-9._-]{1\\,64}$"`
	// Pool is an IPv4 prefix the sessions' addresses come from.
	Pool string `json:"pool" jsonschema:"required,description=IPv4 prefix the sessions' addresses come from"`
	// DNS servers given to clients; empty: the server's address (the appliance's resolver).
	DNS []string `json:"dns,omitempty" jsonschema:"maxItems=2,description=DNS servers for clients; default the server's address"`
	// DownloadKbps and UploadKbps limit each session (0: unlimited), as a queue (DP-16).
	DownloadKbps uint32 `json:"download_kbps,omitempty" jsonschema:"description=Download limit per session in kbit/s; 0: none"`
	UploadKbps   uint32 `json:"upload_kbps,omitempty" jsonschema:"description=Upload limit per session in kbit/s; 0: none"`
	// Quota and OverQuotaProfile (ADR-0093 §1): when a quota is reached the user moves to
	// OverQuotaProfile; empty: they are blocked (notice mode, or refused) until it resets.
	Quota            *PPPoEQuota `json:"quota,omitempty"`
	OverQuotaProfile string      `json:"over_quota_profile,omitempty" jsonschema:"description=Profile a user moves to when a quota is reached; empty: block"`
	Description      string      `json:"description,omitempty"`
}

// PPPoE authentication methods.
const (
	PPPoEAuthPAP      = "pap"
	PPPoEAuthCHAP     = "chap"
	PPPoEAuthMSCHAPv2 = "mschapv2"
)

// PPPoEMaxSessions is the server's default session limit.
const PPPoEMaxSessions = 1000

// SessionMTU is the configured MTU, or PPPoEMTU.
func (s PPPoEServer) SessionMTU() int {
	if s.MTU > 0 {
		return s.MTU
	}
	return PPPoEMTU
}

// AuthMethods are the configured methods, or chap and mschapv2.
func (s PPPoEServer) AuthMethods() []string {
	if len(s.Auth) > 0 {
		return s.Auth
	}
	return []string{PPPoEAuthCHAP, PPPoEAuthMSCHAPv2}
}

// Sessions is the configured session limit, or PPPoEMaxSessions.
func (s PPPoEServer) Sessions() int {
	if s.MaxSessions > 0 {
		return s.MaxSessions
	}
	return PPPoEMaxSessions
}

// Profile returns the profile a user dials in with: theirs, or the default.
func (s PPPoEServer) Profile(u NetworkUser) (PPPoEProfile, bool) {
	name := u.PPPoEProfile
	if name == "" {
		name = s.DefaultProfile
	}
	for _, p := range s.Profiles {
		if p.Name == name {
			return p, true
		}
	}
	return PPPoEProfile{}, false
}

// PPPoEMTU is the MTU of a PPPoE session when none is configured: Ethernet's 1500 less the PPPoE
// and PPP headers (RFC 2516).
const PPPoEMTU = 1492

// SessionMTU is the configured MTU, or PPPoEMTU.
func (p PPPoE) SessionMTU() int {
	if p.MTU > 0 {
		return p.MTU
	}
	return PPPoEMTU
}

// VRF is a routing instance.
type VRF struct {
	Name        string `json:"name" jsonschema:"required,pattern=^[a-zA-Z][a-zA-Z0-9_-]{0\\,31}$"`
	TableID     uint32 `json:"table_id" jsonschema:"required,minimum=1,description=Kernel/VPP table id; unique"`
	Description string `json:"description,omitempty"`
}

// StaticRoute is a static route in a VRF. Exactly one of NextHop, Interface or Blackhole is set
// (a next hop may additionally pin an interface).
type StaticRoute struct {
	Prefix      string `json:"prefix" jsonschema:"required,description=Destination CIDR"`
	NextHop     string `json:"next_hop,omitempty" jsonschema:"description=Gateway IP; must be inside a connected prefix of the same VRF"`
	Interface   string `json:"interface,omitempty" jsonschema:"description=Egress interface (point-to-point or with next_hop)"`
	Blackhole   bool   `json:"blackhole,omitempty"`
	VRF         string `json:"vrf,omitempty"`
	Metric      int    `json:"metric,omitempty" jsonschema:"minimum=0,maximum=255,default=1"`
	Description string `json:"description,omitempty"`
}

// Routing holds dynamic routing protocol settings (rendered to FRR).
type Routing struct {
	BGP  *BGP  `json:"bgp,omitempty"`
	OSPF *OSPF `json:"ospf,omitempty"`
}

// BGP configures a BGP speaker in the default VRF.
type BGP struct {
	ASN       uint32        `json:"asn" jsonschema:"required,minimum=1"`
	RouterID  string        `json:"router_id,omitempty" jsonschema:"description=IPv4 router id; default = highest interface address"`
	Neighbors []BGPNeighbor `json:"neighbors,omitempty"`
	Networks  []string      `json:"networks,omitempty" jsonschema:"description=Prefixes to originate"`
}

// BGPNeighbor is one BGP peer.
type BGPNeighbor struct {
	Address     string `json:"address" jsonschema:"required"`
	RemoteASN   uint32 `json:"remote_asn" jsonschema:"required,minimum=1"`
	Description string `json:"description,omitempty"`
	Password    string `json:"password,omitempty" jsonschema:"description=secret:// reference (TCP-MD5)"`
	// BFD detects a failed path in about a second (300 ms x 3) instead of the BGP hold time.
	BFD bool `json:"bfd,omitempty" jsonschema:"description=Bidirectional Forwarding Detection; the neighbor must enable it too"`
	// Accept filters what is learned from the neighbor: all routes (default), only a default
	// route (the usual choice towards an ISP), or only the listed prefixes (ADR-0082).
	Accept string `json:"accept,omitempty" jsonschema:"enum=all,enum=default,enum=prefixes,default=all"`
	// AcceptPrefixes lists what is accepted with accept=prefixes.
	AcceptPrefixes []BGPPrefixMatch `json:"accept_prefixes,omitempty" jsonschema:"description=With accept=prefixes: the routes accepted from this neighbor"`
	// MaxPrefixes tears the session down when the neighbor sends more prefixes (0: no limit).
	MaxPrefixes int `json:"max_prefixes,omitempty" jsonschema:"minimum=0,maximum=4294967295"`
	// LocalPreference is set on the routes accepted from this neighbor (0: FRR's 100). The
	// higher value wins: the primary link of two gets the higher one.
	LocalPreference uint32 `json:"local_preference,omitempty" jsonschema:"description=Set on routes from this neighbor; higher is preferred (default 100)"`
	// Prepend adds the own AS number that many extra times to what is announced to this
	// neighbor, so the networks look farther away through it (a backup link).
	Prepend int `json:"prepend,omitempty" jsonschema:"minimum=0,maximum=10,description=Extra copies of the own AS number in announcements to this neighbor"`
	// MED is the multi-exit discriminator announced to this neighbor (lower is preferred).
	MED uint32 `json:"med,omitempty" jsonschema:"description=Multi-exit discriminator announced to this neighbor; lower is preferred"`
}

// BGPPrefixMatch accepts the routes inside Prefix whose length is between the prefix's own
// length and MaxLength (FRR "le"; 0: the prefix's length, an exact match).
type BGPPrefixMatch struct {
	Prefix    string `json:"prefix" jsonschema:"required,description=CIDR"`
	MaxLength int    `json:"max_length,omitempty" jsonschema:"minimum=0,maximum=128,description=Longest accepted prefix length; default the prefix's own"`
}

// OSPF configures OSPFv2 in the default VRF.
type OSPF struct {
	RouterID string     `json:"router_id,omitempty"`
	Areas    []OSPFArea `json:"areas,omitempty"`
}

// OSPFArea attaches interfaces to an area.
type OSPFArea struct {
	ID         string   `json:"id" jsonschema:"required,description=Area id (dotted quad or integer)"`
	Interfaces []string `json:"interfaces" jsonschema:"required,minItems=1"`
	Passive    []string `json:"passive,omitempty" jsonschema:"description=Interfaces advertised but not forming adjacencies"`
	// BFD runs Bidirectional Forwarding Detection with the neighbors on the area's interfaces
	// (not the passive ones): a failed path is noticed in about a second (300 ms x 3) instead
	// of the dead interval (40 s by default).
	BFD bool `json:"bfd,omitempty" jsonschema:"description=Bidirectional Forwarding Detection with the neighbors on the area's interfaces; the neighbors must enable it too"`
}

// DHCP holds server and relay configuration (rendered to Kea).
type DHCP struct {
	Server *DHCPServer `json:"server,omitempty"`
	// Server6 serves DHCPv6 (DP-06, ADR-0078): addresses for router advertisements in mode
	// dhcpv6 or assisted, and DNS and domain options to every client of the interface.
	Server6 *DHCPServer6 `json:"server6,omitempty"`
	Relay   *DHCPRelay   `json:"relay,omitempty"`
}

// DHCPServer6 serves DHCPv6 on the listed subnets.
type DHCPServer6 struct {
	Subnets []DHCPSubnet6 `json:"subnets" jsonschema:"required,minItems=1"`
}

// DHCPSubnet6 is one IPv6 subnet served by DHCPv6.
type DHCPSubnet6 struct {
	Interface string   `json:"interface" jsonschema:"required,description=Interface that has an address in subnet"`
	Subnet    string   `json:"subnet" jsonschema:"required,description=IPv6 prefix\\, usually the interface's /64"`
	Pools     []string `json:"pools" jsonschema:"required,minItems=1,description=Ranges \"a::100-a::1ff\" inside subnet"`
	DNS       []string `json:"dns,omitempty" jsonschema:"maxItems=3,description=IPv6 DNS servers offered; default = this appliance if the resolver listens on the interface"`
	// SearchDomains are offered as the domain search list (option 24).
	SearchDomains []string           `json:"search_domains,omitempty" jsonschema:"maxItems=4"`
	LeaseTime     Duration           `json:"lease_time,omitempty" jsonschema:"description=Valid lifetime\\, e.g. 12h (preferred: 5/8 of it)"`
	Reservations  []DHCP6Reservation `json:"reservations,omitempty"`
}

// DHCP6Reservation pins an IPv6 address to a client by its DUID (DHCPv6 has no MAC).
type DHCP6Reservation struct {
	DUID     string `json:"duid" jsonschema:"required,description=Client DUID as hex bytes\\, e.g. 00:01:00:01:2c:..."`
	Address  string `json:"address" jsonschema:"required"`
	Hostname string `json:"hostname,omitempty"`
}

// DHCPServer serves IPv4 leases on the listed subnets.
type DHCPServer struct {
	Subnets []DHCPSubnet `json:"subnets" jsonschema:"required,minItems=1"`
}

// DHCPSubnet is one served subnet.
type DHCPSubnet struct {
	Interface    string            `json:"interface" jsonschema:"required,description=Interface that has an address in subnet"`
	Subnet       string            `json:"subnet" jsonschema:"required,description=IPv4 CIDR"`
	Pools        []string          `json:"pools" jsonschema:"required,minItems=1,description=Ranges \"a.b.c.d-a.b.c.e\" inside subnet"`
	Gateway      string            `json:"gateway,omitempty" jsonschema:"description=Router option; default = interface address"`
	DNS          []string          `json:"dns,omitempty" jsonschema:"description=DNS servers offered; default = this appliance if the resolver listens on the interface"`
	Domain       string            `json:"domain,omitempty"`
	LeaseTime    Duration          `json:"lease_time,omitempty" jsonschema:"description=e.g. 12h"`
	Reservations []DHCPReservation `json:"reservations,omitempty"`
}

// DHCPReservation pins an address to a client.
type DHCPReservation struct {
	MAC      string `json:"mac" jsonschema:"required"`
	Address  string `json:"address" jsonschema:"required"`
	Hostname string `json:"hostname,omitempty"`
}

// DHCPRelay forwards DHCP from the listed interfaces to servers.
type DHCPRelay struct {
	Interfaces []string `json:"interfaces" jsonschema:"required,minItems=1"`
	Servers    []string `json:"servers" jsonschema:"required,minItems=1"`
}

// DNSService configures the recursive resolver offered to clients (Unbound).
type DNSService struct {
	Resolver *Resolver `json:"resolver,omitempty"`
}

// Resolver is the client-facing recursive resolver.
type Resolver struct {
	ListenInterfaces []string `json:"listen_interfaces" jsonschema:"required,minItems=1"`
	Upstreams        []string `json:"upstreams,omitempty" jsonschema:"description=Forwarders (IP[:port] or hostname for DoT); empty = full recursion"`
	DoT              bool     `json:"dot,omitempty" jsonschema:"description=Use DNS over TLS to upstreams"`
	// ISPDNS forwards to the DNS servers the WAN links learned (PPPoE sessions, DHCP leases)
	// when no upstreams are set; with none learned, the resolver recurses (ADR-0151).
	ISPDNS      bool      `json:"isp_dns,omitempty" jsonschema:"description=With no upstreams: forward to the DNS servers the WAN links learned (PPPoE\\, DHCP); recursion while none are known"`
	RPZ         []RPZFeed `json:"rpz,omitempty" jsonschema:"description=Response policy zones for DNS filtering"`
	CacheSizeMB int       `json:"cache_size_mb,omitempty" jsonschema:"minimum=4,maximum=4096,default=64"`
	// DNS64 synthesizes AAAA records for names that have only A records, in the NAT64 rule's
	// prefix (RFC 6147; FW-03), so IPv6-only clients reach IPv4 hosts through NAT64.
	DNS64 bool `json:"dns64,omitempty" jsonschema:"description=Synthesize AAAA records in the NAT64 rule's prefix for names with only A records (DNS64\\, RFC 6147); needs an enabled NAT64 rule"`
}

// RPZFeed is a response-policy-zone source.
type RPZFeed struct {
	Name   string `json:"name" jsonschema:"required"`
	URL    string `json:"url" jsonschema:"required"`
	Action string `json:"action,omitempty" jsonschema:"enum=nxdomain,enum=nodata,enum=drop,enum=passthru,default=nxdomain"`
	// Zones limits the feed to the resolver's clients in these policy zones (ENG-04): a
	// blocklist for the guest zone only. Empty: every client.
	Zones []string `json:"zones,omitempty" jsonschema:"description=Policy zones whose clients the feed applies to; empty: every client"`
}

// ---------------------------------------------------------------------------------------------
// VPN, security services, HA, telemetry (minimal shapes; filled in by DP-07/ENG-03, IDS-08,
// CAP-01, AGT-10, TEL-03)

// VPN groups tunnel configuration.
type VPN struct {
	IPsec []IPsecConnection `json:"ipsec,omitempty"`
	// IPsecRemoteAccess admits road warriors with the IKEv2 clients built into Windows, macOS,
	// iOS and Android (DP-19, ADR-0077).
	IPsecRemoteAccess *IPsecRemoteAccess   `json:"ipsec_remote_access,omitempty"`
	WireGuard         []WireGuardInterface `json:"wireguard,omitempty"`
	// OpenVPN is the OpenVPN server for OpenVPN Connect clients (DP-20, ADR-0113).
	OpenVPN *OpenVPNServer `json:"openvpn,omitempty"`
}

// OpenVPNServer is the OpenVPN 2.6 server (ADR-0113): user name and password logins checked by
// the agent, clients on one interface that zones and rules name.
type OpenVPNServer struct {
	Disabled  bool   `json:"disabled,omitempty"`
	Interface string `json:"interface" jsonschema:"required,pattern=^ovpn[0-9]{1\\,4}$,description=Interface of the clients (zones and rules name it)"`
	// ServerName is what clients connect to: written into the server certificate and the
	// profile.
	ServerName string   `json:"server_name" jsonschema:"required,description=DNS name or IP address the clients connect to"`
	Port       int      `json:"port,omitempty" jsonschema:"minimum=1,maximum=65535,description=Default 1194"`
	Protocol   string   `json:"protocol,omitempty" jsonschema:"enum=udp,enum=tcp,default=udp"`
	Pool       string   `json:"pool" jsonschema:"required,description=IPv4 prefix of the client addresses (/16 to /29); the server takes the first"`
	DNS        []string `json:"dns,omitempty" jsonschema:"maxItems=2,description=DNS servers given to the clients"`
	// Networks are what the clients reach through the tunnel; empty: all their traffic.
	Networks        []string       `json:"networks,omitempty" jsonschema:"description=Networks reached through the tunnel (split tunnel); empty: all traffic"`
	DirectoryGroups []string       `json:"directory_groups,omitempty" jsonschema:"description=Directory groups whose users may connect (* = every directory user with the vpn service)"`
	RADIUS          []RADIUSServer `json:"radius,omitempty" jsonschema:"maxItems=2,description=RADIUS servers checking other users (PAP)"`
	MaxClients      int            `json:"max_clients,omitempty" jsonschema:"minimum=1,maximum=4096,default=250"`
}

// OpenVPN defaults.
const (
	OpenVPNDefaultPort       = 1194
	OpenVPNDefaultMaxClients = 250
)

// ListenPort is the port with its default.
func (o *OpenVPNServer) ListenPort() int {
	if o.Port == 0 {
		return OpenVPNDefaultPort
	}
	return o.Port
}

// Proto is the transport with its default.
func (o *OpenVPNServer) Proto() string {
	if o.Protocol == "" {
		return "udp"
	}
	return o.Protocol
}

// ServerAddress is the server's address in the pool (the first) with the pool's length.
func (o *OpenVPNServer) ServerAddress() (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(o.Pool)
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, false
	}
	p = p.Masked()
	return netip.PrefixFrom(p.Addr().Next(), p.Bits()), true
}

// IPsecRemoteAccess is the IKEv2 remote-access server: EAP-MSCHAPv2 users, an address pool and
// DNS servers given to each client, on one point-to-multipoint tunnel interface.
type IPsecRemoteAccess struct {
	Disabled  bool   `json:"disabled,omitempty"`
	Interface string `json:"interface" jsonschema:"required,pattern=^ipsec[0-9]{1\\,4}$,description=Tunnel interface of the clients (zones and rules name it)"`
	// ServerName is what clients connect to and verify: a DNS name or IP address, written into
	// the server certificate.
	ServerName string   `json:"server_name" jsonschema:"required,description=DNS name or IP address the clients connect to; the server certificate is issued for it"`
	LocalAddr  string   `json:"local_addr,omitempty" jsonschema:"description=Local address IKE listens on; default: the address of the default route's interface"`
	Pool       string   `json:"pool" jsonschema:"required,description=IPv4 prefix the client addresses are taken from"`
	DNS        []string `json:"dns,omitempty" jsonschema:"maxItems=2,description=DNS servers given to the clients"`
	// Networks are what the clients reach through the tunnel; empty: all their traffic.
	Networks []string  `json:"networks,omitempty" jsonschema:"description=Networks reached through the tunnel (split tunnel); empty: all traffic"`
	Users    []VPNUser `json:"users,omitempty" jsonschema:"description=Users of this connection only; directory users come with directory_groups"`
	// DirectoryGroups admits the directory users (identity.users, ADR-0091) of these groups;
	// "*" admits every directory user allowed the vpn service.
	DirectoryGroups []string `json:"directory_groups,omitempty" jsonschema:"description=Directory groups whose users may connect; * = every directory user"`
	IKEProposal     string   `json:"ike_proposal,omitempty" jsonschema:"description=IKE proposals (strongSwan syntax); default: proposals the built-in clients accept"`
	ESPProposal     string   `json:"esp_proposal,omitempty" jsonschema:"description=ESP proposals (strongSwan syntax)"`
}

// VPNUser is a remote-access user (EAP-MSCHAPv2).
type VPNUser struct {
	Name     string `json:"name" jsonschema:"required,pattern=^[A-Za-z0-9._@-]{1\\,64}$"`
	Password string `json:"password" jsonschema:"required,description=secret:// reference"`
	Disabled bool   `json:"disabled,omitempty"`
}

// IPsecConnection is a site-to-site IKEv2 connection: strongSwan negotiates, VPP carries the
// traffic through the connection's tunnel interface (ADR-0042, ADR-0077).
type IPsecConnection struct {
	Name       string `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_-]{1\\,32}$"`
	Disabled   bool   `json:"disabled,omitempty"`
	LocalAddr  string `json:"local_addr,omitempty"`
	RemoteAddr string `json:"remote_addr" jsonschema:"required,description=Peer IP or FQDN; %any for road warriors"`
	LocalID    string `json:"local_id,omitempty"`
	RemoteID   string `json:"remote_id,omitempty"`
	// Auth is how both sides prove who they are: a pre-shared key (default) or X.509
	// certificates (ADR-0083).
	Auth string `json:"auth,omitempty" jsonschema:"enum=psk,enum=certificate,default=psk"`
	PSK  string `json:"psk,omitempty" jsonschema:"description=secret:// reference"`
	// Certificate is an imported PEM bundle (certificate, intermediates, private key) as a
	// secret:// reference; empty with auth=certificate: issued by the appliance's VPN CA.
	Certificate string `json:"certificate,omitempty" jsonschema:"description=secret:// reference to a PEM bundle (certificate\\, intermediates\\, key); empty: issued by the appliance's VPN CA"`
	// PeerCA is the PEM certificate(s) of the authority that issued the peer's certificate.
	PeerCA      string   `json:"peer_ca,omitempty" jsonschema:"description=PEM certificate(s) of the authority that issued the peer's certificate (auth=certificate)"`
	LocalTS     []string `json:"local_ts,omitempty" jsonschema:"description=Local traffic selectors (CIDR)"`
	RemoteTS    []string `json:"remote_ts,omitempty"`
	IKEProposal string   `json:"ike_proposal,omitempty" jsonschema:"default=aes256gcm16-prfsha384-modp3072"`
	ESPProposal string   `json:"esp_proposal,omitempty" jsonschema:"default=aes256gcm16"`
	Interface   string   `json:"interface,omitempty" jsonschema:"description=Route-based tunnel interface name (ipsec0); empty = policy-based"`
}

// WireGuardInterface is a WireGuard tunnel endpoint.
type WireGuardInterface struct {
	Name       string   `json:"name" jsonschema:"required,pattern=^wg[0-9]{1\\,3}$"`
	Disabled   bool     `json:"disabled,omitempty"`
	ListenPort int      `json:"listen_port" jsonschema:"required,minimum=1,maximum=65535"`
	PrivateKey string   `json:"private_key" jsonschema:"required,description=secret:// reference"`
	Addresses  []string `json:"addresses,omitempty"`
	MTU        int      `json:"mtu,omitempty" jsonschema:"minimum=1280,maximum=9216"`
	// Source is the local address tunnel packets are sent from. Empty: the first IPv4 address of
	// the interface that the default route leaves by.
	Source string          `json:"source,omitempty" jsonschema:"description=Local address the tunnel packets are sent from; default: the address of the default route's interface"`
	Peers  []WireGuardPeer `json:"peers,omitempty"`
}

// WireGuardPeer is one remote peer.
type WireGuardPeer struct {
	Name         string   `json:"name,omitempty"`
	PublicKey    string   `json:"public_key" jsonschema:"required"`
	PresharedKey string   `json:"preshared_key,omitempty" jsonschema:"description=secret:// reference"`
	Endpoint     string   `json:"endpoint,omitempty" jsonschema:"description=host:port"`
	AllowedIPs   []string `json:"allowed_ips" jsonschema:"required,minItems=1"`
	Keepalive    int      `json:"keepalive,omitempty" jsonschema:"minimum=0,maximum=65535"`
}

// Firewall engines (ADR-0130).
const (
	FirewallEngineV1       = "v1"
	FirewallEngineV2Shadow = "v2-shadow"
	FirewallEngineV2       = "v2"
)

// Security groups IDS/IPS, capture, feeds and DPI settings.
type Security struct {
	// FirewallEngine selects the session firewall (ADR-0130): v1 (default) is the ACL-plugin
	// compile of ADR-0027; v2-shadow also runs gfw v2 on SFDP, which judges every connection
	// by zone pair and records what it would deny while v1 keeps enforcing; v2 enforces with
	// gfw v2 alone, stage 1 cut down to what v2 does not cover (FW-10, ADR-0139).
	FirewallEngine string       `json:"firewall_engine,omitempty" jsonschema:"enum=v1,enum=v2-shadow,enum=v2,default=v1,description=Session firewall engine: v1 (ACL plugin)\\, v2-shadow (v1 enforces; gfw v2 judges every connection by zone pair and records what it would deny) or v2 (gfw v2 enforces alone)"`
	IPSProfiles    []IPSProfile `json:"ips_profiles,omitempty"`
	// IPSFailClosed drops inline-inspected traffic while Suricata passes nothing; the default
	// forwards it uninspected (fail-open, ADR-0035).
	IPSFailClosed bool `json:"ips_fail_closed,omitempty" jsonschema:"description=While the IPS engine is down: drop inline-inspected traffic (true) or forward it uninspected (false\\, default)"`
	// IPSFailOpenBusy forwards inline traffic uninspected when the steering path is overloaded
	// (parking full, no buffers); the default drops it, as an overloaded inline IPS does.
	IPSFailOpenBusy bool             `json:"ips_fail_open_busy,omitempty" jsonschema:"description=When inline inspection is overloaded: forward traffic uninspected (true) or drop it (false\\, default)"`
	CaptureProfiles []CaptureProfile `json:"capture_profiles,omitempty"`
	// CaptureDiskPercent bounds the captures' share of their filesystem; the oldest go first
	// (ADR-0060 §6).
	CaptureDiskPercent int `json:"capture_disk_percent,omitempty" jsonschema:"minimum=1,maximum=80,default=20"`
	// CaptureEncrypt encrypts new capture segments at rest to a key derived from the appliance's
	// key-encryption key (SEC-05, ADR-0124); downloads decrypt them. Segments already written
	// keep their form.
	CaptureEncrypt bool   `json:"capture_encrypt,omitempty" jsonschema:"description=Encrypt packet captures at rest (AES-256-GCM; the key is sealed to the TPM where present). Downloads are decrypted for users with capture:read"`
	Feeds          []Feed `json:"feeds,omitempty"`
	// CustomRules are the operator's own Suricata rules (IDS-06): installed with the managed
	// rulesets, as written (their own actions; profile categories and SID overrides do not
	// apply). Rules this Suricata cannot load are left out and counted.
	CustomRules string `json:"custom_rules,omitempty" jsonschema:"description=Your own Suricata rules\\, one per line ('#' starts a comment); installed as written with the managed rulesets"`
	// URLCategories is where the URL category lists come from (ADR-0089). The agent fetches
	// the categories that app objects name.
	URLCategories URLCategories `json:"url_categories,omitzero"`
	DPI           DPI           `json:"dpi"`
	// ControlPlane limits the traffic the data plane hands to the appliance's own services (DNS,
	// DHCP, routing protocols, VPN key exchange): control-plane policing (FW-06, ADR-0041).
	ControlPlane ControlPlane `json:"control_plane,omitzero"`
	// BlockExceptions are never blocked by alerts (ADR-0054): no flow with an endpoint in them,
	// no such address. The appliance's own addresses are always exceptions.
	BlockExceptions []string `json:"block_exceptions,omitempty" jsonschema:"description=Networks (CIDR) that alert-driven blocking never blocks"`
	// Suppressions silence IDS signatures, everywhere or for some hosts (UI-07 rule tuning,
	// ADR-0105): Suricata's threshold file, for all profiles.
	Suppressions []Suppression `json:"suppressions,omitempty" jsonschema:"maxItems=2000"`
	// L2Guard watches the LAN for ARP spoofing, address conflicts and loops (FW-14, ADR-0103).
	L2Guard L2Guard `json:"l2_guard,omitzero"`
	// Zeek is the optional network sensor on the VPP mirror (IDS-10, ADR-0126): protocol logs
	// (connections, DNS, HTTP, TLS, files, notices, weirds) in the analytics store. Off by default.
	Zeek Zeek `json:"zeek,omitzero"`
	// TLSInspection decrypts the HTTPS of chosen clients for full-URL filtering and logging
	// (DPI-10, ADR-0181). Off by default.
	TLSInspection TLSInspection `json:"tls_inspection,omitzero"`
}

// TLSInspection configures HTTPS decryption (DPI-10, ADR-0181). Clients must trust the
// appliance's inspection CA. Connections to the bypass categories and domains, from excluded
// clients, with an Encrypted Client Hello, or from apps that refuse the inspection certificate
// pass through undecrypted. Only connections to the Internet (the default route) are inspected.
type TLSInspection struct {
	Enabled bool `json:"enabled,omitempty" jsonschema:"description=Decrypt HTTPS of the listed sources (off by default)"`
	// NoticeAccepted records that the administrator read the notice: users must be told, and
	// local law may require their consent. Enabling needs it.
	NoticeAccepted bool `json:"notice_accepted,omitempty" jsonschema:"description=The administrator accepted the notice: users are informed that their HTTPS is decrypted\\, as local law requires"`
	// Sources are the inspected clients (CIDR).
	Sources []string `json:"sources,omitempty" jsonschema:"maxItems=256,description=Clients whose HTTPS is decrypted (addresses or CIDR)"`
	// ExcludeClients are never inspected (CIDR), inside Sources.
	ExcludeClients []string `json:"exclude_clients,omitempty" jsonschema:"maxItems=256,description=Clients never decrypted (addresses or CIDR)"`
	// BypassCategories are web categories never decrypted; nil: DefaultTLSBypassCategories.
	BypassCategories []string `json:"bypass_categories,omitempty" jsonschema:"maxItems=128,description=Web categories never decrypted; empty = bank and financial (UT1 has no health or government category: list those as domains)"`
	// BypassDomains are never decrypted (a domain and its subdomains).
	BypassDomains []string `json:"bypass_domains,omitempty" jsonschema:"maxItems=4096,description=Domains never decrypted (with their subdomains)"`
	// FailClosed drops inspected HTTPS while the proxy is down; the default passes it through
	// uninspected.
	FailClosed bool `json:"fail_closed,omitempty" jsonschema:"description=While the inspection proxy is down: drop the inspected clients' HTTPS (true) or let it through uninspected (false\\, default)"`
	// AllowQUIC lets the inspected clients use QUIC (HTTP/3), which is not inspected; by
	// default it is blocked for them, so browsers fall back to TCP.
	AllowQUIC bool `json:"allow_quic,omitempty" jsonschema:"description=Let inspected clients use QUIC (HTTP/3)\\, which bypasses inspection; blocked by default so browsers use TCP"`
	// LogURLs keeps a record of each decrypted request's full URL (its own retention).
	LogURLs bool `json:"log_urls,omitempty" jsonschema:"description=Record the full URL of each decrypted request"`
}

// TLSBypassCategories are the web categories never decrypted: bypass_categories, else the
// defaults.
func (t TLSInspection) TLSBypassCategories() []string {
	if len(t.BypassCategories) > 0 {
		return t.BypassCategories
	}
	return DefaultTLSBypassCategories
}

// DefaultTLSBypassCategories are never decrypted unless bypass_categories says otherwise.
// UT1 has no health or government category: those sites go in bypass_domains (or a domain
// feed used as a category, ADR-0148).
var DefaultTLSBypassCategories = []string{"bank", "financial"}

// Zeek configures the optional Zeek sensor (IDS-10, ADR-0126). The data plane mirrors the
// monitored zones' interfaces (NAT outside interfaces excepted) into Zeek's own capture
// interface; Zeek's logs go to ClickHouse.
type Zeek struct {
	Enabled bool `json:"enabled,omitempty" jsonschema:"description=Run the Zeek network sensor on a mirror of the monitored zones (off by default)"`
	// Zones are the zones whose interfaces are mirrored to Zeek; empty: every zone.
	Zones []string `json:"zones,omitempty" jsonschema:"maxItems=64,description=Zones whose traffic Zeek sees; empty = every zone (NAT outside interfaces are never mirrored)"`
}

// Suppression silences one IDS signature (ADR-0105): no alert, so no alert-driven block either.
// With a Track it applies only to traffic from (by_src), to (by_dst) or from or to (by_either)
// the listed addresses. Drop rules still drop: suppression hides alerts, as in Suricata.
type Suppression struct {
	SID   uint32   `json:"sid" jsonschema:"required,minimum=1,description=Signature id"`
	GID   uint32   `json:"gid,omitempty" jsonschema:"minimum=0,description=Generator id; 0 or 1 = rules (default)"`
	Track string   `json:"track,omitempty" jsonschema:"enum=by_src,enum=by_dst,enum=by_either,description=Only for these sources\\, destinations or either; empty = everywhere"`
	IPs   []string `json:"ips,omitempty" jsonschema:"maxItems=64,description=Addresses or networks (CIDR) the suppression applies to; required with track"`
	Note  string   `json:"note,omitempty" jsonschema:"maxLength=200,description=Why it is suppressed"`
}

// MaxSuppressions bounds security.suppressions.
const MaxSuppressions = 2000

// L2Guard is the ARP-spoofing, address-conflict and loop detector (FW-14, ADR-0103). On by
// default; it only raises alerts.
type L2Guard struct {
	Disabled bool `json:"disabled,omitempty" jsonschema:"description=Turn off ARP-spoofing\\, address-conflict and loop alerts"`
	// StormPPS is the broadcast packets per second received on one data port that count as a
	// broadcast storm (a loop); 0: 2000.
	StormPPS int `json:"storm_pps,omitempty" jsonschema:"minimum=100,maximum=10000000,default=2000,description=Broadcast packets per second on one port that count as a storm"`
	// MACMoves is the bridge MAC moves per second that count as MAC flapping (a loop); 0: 20.
	MACMoves int `json:"mac_moves,omitempty" jsonschema:"minimum=1,maximum=1000000,default=20,description=Bridge MAC moves per second that count as MAC flapping"`
	// Protected are addresses whose MAC change is critical, such as servers; the gateways of
	// static routes and Internet links always are.
	Protected []string `json:"protected,omitempty" jsonschema:"maxItems=256,description=Addresses whose MAC change is a critical alert (gateways are always included)"`
}

// ControlPlane is control-plane policing: one rate limit on all traffic to the appliance's own
// services through the data ports. On by default.
type ControlPlane struct {
	Disabled bool `json:"disabled,omitempty" jsonschema:"description=Turn control-plane policing off"`
	// RatePPS is the limit in packets per second; 0 means the default (10000).
	RatePPS int `json:"rate_pps,omitempty" jsonschema:"minimum=0,maximum=10000000,description=Packets per second to the appliance's own services through the data ports; 0 = default 10000"`
}

// DefaultControlPlanePPS is the control-plane policing rate when none is configured.
const DefaultControlPlanePPS = 10000

// MaxCustomRulesBytes bounds security.custom_rules.
const MaxCustomRulesBytes = 512 << 10

// IPSProfile selects rule categories and their actions; referenced from policy rules.
type IPSProfile struct {
	Name           string   `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_-]{1\\,32}$"`
	Mode           string   `json:"mode" jsonschema:"required,enum=ids,enum=ips"`
	Categories     []string `json:"categories,omitempty" jsonschema:"description=Enabled rule categories; empty = all"`
	DropOnSeverity int      `json:"drop_on_severity,omitempty" jsonschema:"minimum=0,maximum=4,description=In IPS mode\\, drop alerts with Suricata severity <= this (1 = highest; noalert rules are not converted); 0 = alert only"`
	Suppress       []uint32 `json:"suppress,omitempty" jsonschema:"description=Rule SIDs to suppress"`
	// Per-rule overrides of the managed rulesets (ADR-0037 addendum), applied like
	// suricata-update's disable.conf, enable.conf and drop.conf, in that order; AlertSIDs then
	// keep rules as alerts whatever drop_on_severity says (a per-signature exception).
	DisableSIDs []uint32 `json:"disable_sids,omitempty" jsonschema:"description=Managed-ruleset SIDs to leave out"`
	EnableSIDs  []uint32 `json:"enable_sids,omitempty" jsonschema:"description=Managed-ruleset SIDs to load although the feed ships them disabled"`
	DropSIDs    []uint32 `json:"drop_sids,omitempty" jsonschema:"description=Managed-ruleset SIDs to turn into drop rules (ips mode)"`
	AlertSIDs   []uint32 `json:"alert_sids,omitempty" jsonschema:"description=Managed-ruleset SIDs that stay alert rules (exceptions to drop_on_severity and drop_sids)"`
	// Block is alert-driven blocking (ADR-0054): in ids mode, an alert on a flow of this profile
	// blocks the rest of the flow, and optionally an address, in the data plane.
	Block AlertBlock `json:"block,omitzero"`
	// Flow bypass (ADR-0090): flows of this profile stop being sent to Suricata once they
	// carried BypassAfterMB MiB, or were identified as one of BypassApps. Off by default.
	BypassAfterMB int      `json:"bypass_after_mb,omitempty" jsonschema:"minimum=0,maximum=100000,description=Stop inspecting a flow once it carried this many MiB (both directions); 0 = never"`
	BypassApps    []string `json:"bypass_apps,omitempty" jsonschema:"maxItems=64,description=Stop inspecting flows DPI identifies as these applications (nDPI names as in app objects\\, e.g. YouTube\\, TLS.Netflix\\, cat:Streaming)"`
}

// MaxBypassMB is the largest IPS bypass threshold in MiB (ADR-0090).
const MaxBypassMB = 100000

// AlertBlock is a profile's alert-driven blocking (ADR-0054).
type AlertBlock struct {
	// OnSeverity blocks on alerts of this Suricata severity or higher (1 = highest); 0 = off.
	OnSeverity int `json:"on_severity,omitempty" jsonschema:"minimum=0,maximum=4,description=Block the flow on alerts with severity <= this (1 = highest); 0 = no blocking"`
	// Categories, when set, limit blocking to alerts of these Suricata classtype descriptions.
	Categories []string `json:"categories,omitempty" jsonschema:"description=Only alerts in these categories block; empty = all"`
	// Address also blocks an address of the alerting packet: none (the flow only), source,
	// destination or both.
	Address string `json:"address,omitempty" jsonschema:"enum=,enum=none,enum=source,enum=destination,enum=both,description=Also block this address of the alert: none (default)\\, source\\, destination or both"`
	// AddressMinutes is how long an address stays blocked; 0 = the default (60).
	AddressMinutes int `json:"address_minutes,omitempty" jsonschema:"minimum=0,maximum=10080,description=How long an address stays blocked in minutes; 0 = 60"`
}

// DefaultBlockMinutes is how long an alert blocks an address when the profile does not say.
const DefaultBlockMinutes = 60

// MaxIPSProfiles is the most IPS profiles: the data plane identifies a flow's profile by its
// position in a 64-bit mask (ADR-0054).
const MaxIPSProfiles = 64

// CaptureProfile defines what to capture for forensic storage; referenced from policy rules.
type CaptureProfile struct {
	Name    string `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_-]{1\\,32}$"`
	Snaplen int    `json:"snaplen,omitempty" jsonschema:"minimum=64,maximum=65535,default=1600"`
	// OnAlertOnly holds a flow's packets in memory and keeps them only when an IDS alert names
	// the flow, with the packets after it (ADR-0060 §3).
	OnAlertOnly bool `json:"on_alert_only,omitempty"`
	// MaxMBPerDay bounds what the profile stores a day (UTC); 0: only the disk share bounds it.
	MaxMBPerDay int `json:"max_mb_per_day,omitempty" jsonschema:"minimum=0,maximum=1000000"`
}

// MaxCaptureProfiles is the data plane's limit (gdpi).
const MaxCaptureProfiles = 64

// Feed is a threat-intelligence or category list source. An ip feed is used through address
// objects of type feed (ADR-0088), a domain feed as the web category feed-<name> (ADR-0148).
type Feed struct {
	Name     string   `json:"name" jsonschema:"required"`
	Type     string   `json:"type" jsonschema:"required,enum=ip,enum=domain,enum=url,enum=suricata-rules"`
	URL      string   `json:"url,omitempty" jsonschema:"description=Empty = distributed by Gencore Central"`
	Interval Duration `json:"interval,omitempty" jsonschema:"description=Refresh interval (e.g. 1h)"`
	Disabled bool     `json:"disabled,omitempty"`
}

// URLCategories configures the URL category lists (ADR-0089).
type URLCategories struct {
	// Source is the base URL of the lists: <source><category>.tar.gz, UT1's layout. Empty
	// means UT1 (DefaultURLCategorySource); a mirror on the local network works the same way.
	// URLCategorySourceUpdates takes them from the signed update repository instead.
	Source string `json:"source,omitempty" jsonschema:"description=Base URL of the category archives (<source><category>.tar.gz); empty = Université Toulouse Capitole (UT1); update-repository = the signed lists from Central or the update server (no Internet access needed)"`
	// Interval between refreshes; 0 means 24h. UT1 changes daily.
	Interval Duration `json:"interval,omitempty" jsonschema:"description=Refresh interval (e.g. 24h); minimum 1h"`
	// Report names categories downloaded for reporting only (TEL-14): flows to their sites are
	// categorised in web activity and reports though no rule names them. They are not
	// enforced, in the data plane or the resolver. They count toward the 64 categories.
	Report []string `json:"report,omitempty" jsonschema:"description=Categories (UT1 list names) to categorise traffic by in web activity and reports\\, without blocking; with the categories app objects name\\, at most 64"`
}

// URLCategorySourceUpdates takes the lists from the update repository (feeds/urlcat/<category>.tar.gz,
// ADR-0089 §5), for appliances without Internet access.
const URLCategorySourceUpdates = "update-repository"

// DefaultURLCategorySource is UT1's download directory (CC BY-SA 4.0, ADR-0089).
const DefaultURLCategorySource = "https://dsi.ut-capitole.fr/blacklists/download/"

// DPI holds deep-packet-inspection settings.
type DPI struct {
	Disabled bool `json:"disabled,omitempty"`
	// CustomApps are application signatures of the operator's (ADR-0120): nDPI custom
	// protocols that rules and app objects name like nDPI's own applications.
	CustomApps []CustomApp `json:"custom_apps,omitempty" jsonschema:"maxItems=256,description=Custom applications (nDPI custom protocols); app objects name them like built-in applications"`
}

// Limits of a custom application (ADR-0120). nDPI keeps 5 port ranges per protocol and
// transport.
const (
	MaxCustomApps        = 256
	MaxCustomAppHosts    = 64
	MaxCustomAppPrefixes = 64
	MaxCustomAppPorts    = 5
)

// CustomApp is an operator-defined application signature (nDPI custom protocol, ADR-0120). A
// flow is the application when its server name, server address or server port matches.
type CustomApp struct {
	Name        string   `json:"name" jsonschema:"required,pattern=^[A-Za-z][A-Za-z0-9_-]{0\\,47}$,description=Application name as rules and app objects use it; must not be an nDPI application name"`
	Description string   `json:"description,omitempty" jsonschema:"maxLength=200"`
	Hosts       []string `json:"hosts,omitempty" jsonschema:"maxItems=64,description=Host names matched against the TLS/QUIC server name\\, HTTP Host and DNS name (example.com also matches www.example.com)"`
	Prefixes    []string `json:"prefixes,omitempty" jsonschema:"maxItems=64,description=Server networks (IPv4 or IPv6 CIDR)"`
	Ports       []string `json:"ports,omitempty" jsonschema:"maxItems=10,description=Server ports: tcp:<port>\\, udp:<port> or a range such as tcp:8000-8100; at most 5 per protocol"`
}

// HA configures an active/passive pair (ADR-0122).
type HA struct {
	Mode string `json:"mode,omitempty" jsonschema:"enum=standalone,enum=active-passive,default=standalone"`
	// Role says which node leads: the primary runs the groups at their priority and pushes the
	// shared configuration; the secondary runs them 100 lower.
	Role     string `json:"role,omitempty" jsonschema:"enum=primary,enum=secondary,description=Required in active-passive"`
	PeerAddr string `json:"peer_addr,omitempty" jsonschema:"description=The other node's address on the sync link"`
	// PairKey authenticates the two nodes to each other: DHCP lease sync and configuration sync
	// (ADR-0122). The same secret on both nodes.
	PairKey string      `json:"pair_key,omitempty" jsonschema:"description=secret:// reference to the key the two nodes share (lease and configuration sync); required in active-passive"`
	VRRP    []VRRPGroup `json:"vrrp,omitempty"`
}

// SyncAddr is this node's address on the sync link: the static interface address whose subnet
// holds PeerAddr, and its interface.
func (c *Config) SyncAddr() (netip.Addr, string, bool) {
	peer, err := netip.ParseAddr(c.HA.PeerAddr)
	if err != nil {
		return netip.Addr{}, "", false
	}
	check := func(_ string, ip IPConfig) (netip.Addr, bool) {
		for _, s := range ip.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Contains(peer) && p.Addr() != peer {
				return p.Addr(), true
			}
		}
		return netip.Addr{}, false
	}
	for _, it := range c.Network.Interfaces {
		if a, ok := check(it.Name, it.IPConfig); ok {
			return a, it.Name, true
		}
	}
	for _, it := range c.Network.VLANs {
		if a, ok := check(it.Name, it.IPConfig); ok {
			return a, it.Name, true
		}
	}
	for _, it := range c.Network.Bonds {
		if a, ok := check(it.Name, it.IPConfig); ok {
			return a, it.Name, true
		}
	}
	for _, it := range c.Network.Bridges {
		if a, ok := check(it.Name, it.IPConfig); ok {
			return a, it.Name, true
		}
	}
	return netip.Addr{}, "", false
}

// HAVirtualAddr is the first virtual address of the groups on iface that lies in subnet: the
// address clients use as their gateway and resolver in an HA pair.
func (c *Config) HAVirtualAddr(iface string, subnet netip.Prefix) (netip.Addr, bool) {
	if c.HA.Mode != "active-passive" {
		return netip.Addr{}, false
	}
	for _, g := range c.HA.VRRP {
		if g.Interface != iface {
			continue
		}
		for _, v := range g.VIPs {
			if p, err := netip.ParsePrefix(v); err == nil && subnet.Contains(p.Addr()) {
				return p.Addr(), true
			}
		}
	}
	return netip.Addr{}, false
}

// HA roles.
const (
	HAPrimary   = "primary"
	HASecondary = "secondary"
)

// HASyncPort is the configuration sync listener on the sync link (ADR-0122 §4).
const HASyncPort = 8007

// VRRPGroup is one virtual router (VRRPv3, RFC 5798): virtual addresses the active node owns.
type VRRPGroup struct {
	Interface string `json:"interface" jsonschema:"required"`
	VRID      int    `json:"vrid" jsonschema:"required,minimum=1,maximum=255"`
	// Priority is the primary's; the secondary runs priority - 100 (at least 1).
	Priority int      `json:"priority,omitempty" jsonschema:"minimum=2,maximum=254,default=200,description=The primary's priority; the secondary runs it 100 lower (at least 1)"`
	VIPs     []string `json:"vips" jsonschema:"required,minItems=1,description=Virtual addresses (CIDR) of one family in a subnet of the interface"`
	// Preempt: the higher-priority node takes the group back (default true). Tracking hands
	// over only when the other node preempts.
	Preempt *bool `json:"preempt,omitempty" jsonschema:"default=true,description=The higher-priority node takes the group back; tracking needs it"`
	// AdvertisementMS is the advertisement interval; failover takes about three of them.
	AdvertisementMS int `json:"advertisement_ms,omitempty" jsonschema:"minimum=100,maximum=40950,default=1000,description=Advertisement interval in ms (10 ms steps); failover takes about 3 x this"`
	// Track lowers the priority while an interface is down.
	Track []VRRPTrack `json:"track,omitempty"`
	// Peers turn on unicast VRRP to these addresses (networks that drop multicast).
	Peers []string `json:"peers,omitempty" jsonschema:"description=Unicast VRRP to these addresses of the other node (where multicast is filtered)"`
}

// VRRPTrack is a tracked interface (DP-09).
type VRRPTrack struct {
	Interface string `json:"interface" jsonschema:"required"`
	Decrement int    `json:"decrement,omitempty" jsonschema:"minimum=1,maximum=254,default=150,description=Priority taken off while the interface is down"`
}

// VRRP defaults (ADR-0122).
const (
	VRRPDefaultPriority  = 200
	VRRPSecondaryOffset  = 100
	VRRPDefaultAdvertMS  = 1000
	VRRPDefaultDecrement = 150
)

// PreemptOn reports whether the group preempts (default true).
func (g VRRPGroup) PreemptOn() bool { return g.Preempt == nil || *g.Preempt }

// RunPriority is the priority this node runs the group at.
func (g VRRPGroup) RunPriority(role string) int {
	p := g.Priority
	if p == 0 {
		p = VRRPDefaultPriority
	}
	if role == HASecondary {
		p = max(1, p-VRRPSecondaryOffset)
	}
	return p
}

// Telemetry configures flow export, Central connectivity and local retention.
type Telemetry struct {
	Flows     Flows     `json:"flows"`
	Central   Central   `json:"central"`
	Retention Retention `json:"retention"`
	// Reports are saved report templates, run on demand or mailed on a schedule (TEL-15,
	// ADR-0111).
	Reports []Report `json:"reports,omitempty"`
}

// Report is a saved report template (ADR-0111): which sections, for which clients, users or
// zones, and when it is mailed.
type Report struct {
	Name     string   `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_-]{1\\,32}$"`
	Title    string   `json:"title,omitempty" jsonschema:"maxLength=100,description=Heading of the report; default the name"`
	Sections []string `json:"sections,omitempty" jsonschema:"description=bandwidth\\, clients\\, users\\, applications\\, categories\\, sites\\, blocked\\, threats\\, vpn_users; empty = all"`
	// Clients, Users and Zones narrow the report to these clients (addresses or networks),
	// network users and zones; empty = everything.
	Clients []string `json:"clients,omitempty" jsonschema:"description=Client addresses or networks (CIDR)"`
	Users   []string `json:"users,omitempty"`
	Zones   []string `json:"zones,omitempty"`
	Top     int      `json:"top,omitempty" jsonschema:"minimum=1,maximum=100,default=10,description=Rows of each top list"`
	// Schedule mails the previous day, week (Monday to Sunday) or month, in the appliance's
	// time zone, to To (default: the notification recipients) over the notification mail server.
	Schedule string   `json:"schedule,omitempty" jsonschema:"enum=daily,enum=weekly,enum=monthly,description=Empty = on demand only"`
	Formats  []string `json:"formats,omitempty" jsonschema:"description=pdf and/or csv; default pdf"`
	To       []string `json:"to,omitempty" jsonschema:"description=Recipients; default system.notifications.email.to"`
	Disabled bool     `json:"disabled,omitempty"`
}

// ReportSections are the sections a report can have, in report order.
var ReportSections = []string{"bandwidth", "clients", "users", "applications", "categories", "sites", "blocked", "threats", "vpn_users"}

// ReportSchedules are the report periods.
var ReportSchedules = []string{"daily", "weekly", "monthly"}

// Flows configures IPFIX export from the data plane (docs/plan/06-ipfix-design.md).
type Flows struct {
	Disabled      bool     `json:"disabled,omitempty"`
	ActiveTimeout Duration `json:"active_timeout,omitempty" jsonschema:"default=60s"`
	IdleTimeout   Duration `json:"idle_timeout,omitempty" jsonschema:"default=15s"`
	Sampling      int      `json:"sampling,omitempty" jsonschema:"minimum=1,default=1,description=1 = every packet"`
}

// Central configures the link to Gencore Central.
type Central struct {
	URL      string `json:"url,omitempty" jsonschema:"description=https://central.example:443; empty = standalone"`
	Enrolled bool   `json:"enrolled,omitempty" jsonschema:"description=Set by the agent after enrollment"`
}

// MaxRetentionDays bounds every data set's retention (two years).
const MaxRetentionDays = 730

// Retention sets how many days the appliance keeps each data set (TEL-15, ADR-0110). A data
// set left out (0) keeps the retention it was installed with; the agent never shortens what an
// operator did not set.
type Retention struct {
	FlowsDays    int `json:"flows_days,omitempty" jsonschema:"minimum=1,maximum=730,description=Flow records and session ends (installed: 30)"`
	SessionsDays int `json:"sessions_days,omitempty" jsonschema:"minimum=1,maximum=730,description=Correlated sessions (installed: 90)"`
	WebDays      int `json:"web_days,omitempty" jsonschema:"minimum=1,maximum=730,description=DNS\\, TLS and HTTP events (installed: 30)"`
	AlertsDays   int `json:"alerts_days,omitempty" jsonschema:"minimum=1,maximum=730,description=IDS and L2 alerts (installed: 180)"`
	NATDays      int `json:"nat_days,omitempty" jsonschema:"minimum=1,maximum=730,description=NAT log (installed: 180)"`
	StatsDays    int `json:"stats_days,omitempty" jsonschema:"minimum=1,maximum=730,description=Per-minute client\\, application and user statistics (installed: 365)"`
	TrafficDays  int `json:"traffic_days,omitempty" jsonschema:"minimum=1,maximum=730,description=Hourly client traffic history (installed: 730)"`
	SummaryDays  int `json:"summary_days,omitempty" jsonschema:"minimum=1,maximum=730,description=Hourly usage and site summaries that reports and long periods read (installed: 730)"`
	HealthDays   int `json:"health_days,omitempty" jsonschema:"minimum=1,maximum=730,description=Appliance health metrics (installed: 90)"`
	ZeekDays     int `json:"zeek_days,omitempty" jsonschema:"minimum=1,maximum=730,description=Zeek network sensor logs (installed: 30)"`
	LoginsDays   int `json:"logins_days,omitempty" jsonschema:"minimum=1,maximum=730,description=Login history\\, NAT port blocks and mappings (installed: 365)"`
	IPDRDays     int `json:"ipdr_days,omitempty" jsonschema:"minimum=1,maximum=730,description=The NAT log\\, sessions and login history are kept at least this long (legal requirement); a shorter value for one of them is refused"`
	CapturesDays int `json:"captures_days,omitempty" jsonschema:"minimum=1,maximum=730,default=7,description=Packet captures on disk"`
}
