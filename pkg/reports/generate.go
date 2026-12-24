package reports

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Querier runs ClickHouse statements. On an appliance it fills {device:String} with the
// appliance's id (analytics.Client); Central's querier needs no such parameter, because a
// fleet report names its devices (Scope.Devices).
type Querier interface {
	Query(ctx context.Context, sql string, params map[string]string, dst any) error
}

// Scope is what a report covers (ADR-0111; fleets ADR-0116).
type Scope struct {
	// Hostname heads the report: the appliance's name, or the fleet's ("3 appliances in emea").
	Hostname string
	// VPNZones are the zones whose users the vpn_users section lists.
	VPNZones []string
	// Devices, when set, makes a fleet report over these device ids; empty means the one
	// appliance the querier answers for.
	Devices []string
	// DeviceNames names the devices in fleet sections.
	DeviceNames map[string]string
}

// Fleet reports whether the scope covers named devices (Central).
func (s Scope) Fleet() bool { return len(s.Devices) > 0 }

// SectionAppliances is the fleet section listing traffic per appliance (ADR-0116); it is
// added in front of the others in fleet reports.
const SectionAppliances = "appliances"

// FleetSections are the sections a fleet report can have, in report order.
var FleetSections = append([]string{SectionAppliances}, appconfig.ReportSections...)

// Kind of a column's values: how the PDF shows them (CSV has the raw value).
type Kind int

// Column kinds.
const (
	Text Kind = iota
	Bytes
	Count
)

// Column is one column of a section's table.
type Column struct {
	Title string
	Kind  Kind
}

// Section is one part of a report.
type Section struct {
	ID      string
	Title   string
	Note    string // shown under the title (what is counted, or why it is empty)
	Columns []Column
	Rows    [][]string
	Chart   *Chart
}

// Chart is the bandwidth chart.
type Chart struct {
	Labels []string
	Series []string
	Values [][]float64
}

// Report is a generated report.
type Report struct {
	Name      string
	Title     string
	Hostname  string
	Period    Period
	Generated time.Time
	Filters   [][2]string // what the report is narrowed to
	Summary   [][2]string // headline figures
	Sections  []Section
}

var sectionTitles = map[string]string{
	"bandwidth": "Bandwidth", "clients": "Top clients", "users": "Top users", "applications": "Top applications",
	"categories": "Web categories", "sites": "Top sites", "blocked": "Blocked traffic", "threats": "Threats",
	"vpn_users": "VPN users", SectionAppliances: "Appliances",
}

// Generate builds report r over scope sc for p.
func Generate(ctx context.Context, q Querier, sc Scope, r appconfig.Report, p Period, now time.Time) (*Report, error) {
	top := r.Top
	if top == 0 {
		top = 10
	}
	g := &gen{q: q, p: p, top: top, sc: sc, params: map[string]string{
		"from": p.From.UTC().Format(time.DateTime), "to": p.To.UTC().Format(time.DateTime),
		"tz": p.Loc.String(), "top": strconv.Itoa(top),
	}}
	g.device = "device_id = {device:String}"
	if sc.Fleet() {
		g.device = "has(" + g.array("devices", sc.Devices) + ", device_id)"
	}
	g.filters(r)
	out := &Report{Name: r.Name, Title: r.Title, Hostname: sc.Hostname, Period: p, Generated: now}
	if out.Title == "" {
		out.Title = r.Name
	}
	if len(r.Clients) > 0 {
		out.Filters = append(out.Filters, [2]string{"Clients", strings.Join(r.Clients, ", ")})
	}
	if len(r.Users) > 0 {
		out.Filters = append(out.Filters, [2]string{"Users", strings.Join(r.Users, ", ")})
	}
	if len(r.Zones) > 0 {
		out.Filters = append(out.Filters, [2]string{"Zones", strings.Join(r.Zones, ", ")})
	}
	if err := g.summary(ctx, out); err != nil {
		return nil, err
	}
	order := appconfig.ReportSections
	if sc.Fleet() {
		order = FleetSections
	}
	sections := r.Sections
	if len(sections) == 0 {
		sections = order
	}
	for _, id := range order { // report order, whatever the template's
		if !slices.Contains(sections, id) {
			continue
		}
		s := Section{ID: id, Title: sectionTitles[id]}
		var err error
		switch id {
		case SectionAppliances:
			err = g.appliances(ctx, &s)
		case "bandwidth":
			err = g.bandwidth(ctx, &s)
		case "clients":
			err = g.clients(ctx, &s)
		case "users":
			err = g.users(ctx, &s, "", "Network users identified by RADIUS, VPN, PPPoE or the portal.")
		case "applications":
			err = g.applications(ctx, &s)
		case "categories":
			err = g.categories(ctx, &s)
		case "sites":
			err = g.sites(ctx, &s)
		case "blocked":
			err = g.blocked(ctx, &s)
		case "threats":
			err = g.threats(ctx, &s, len(r.Users) > 0)
		case "vpn_users":
			zones := sc.VPNZones
			if len(zones) == 0 {
				s.Note = "No zone contains a VPN interface (WireGuard, IPsec remote access or OpenVPN)."
				break
			}
			err = g.users(ctx, &s, "zone IN "+g.array("vpnzones", zones),
				"Traffic of clients connected through the VPN zones "+strings.Join(zones, ", ")+".")
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		out.Sections = append(out.Sections, s)
	}
	return out, nil
}

// VPNZones are the zones holding WireGuard, IPsec remote-access or OpenVPN interfaces.
func VPNZones(cfg *appconfig.Config) []string {
	vpn := map[string]bool{}
	for _, w := range cfg.VPN.WireGuard {
		vpn[w.Name] = true
	}
	if ra := cfg.VPN.IPsecRemoteAccess; ra != nil && !ra.Disabled {
		vpn[ra.Interface] = true
	}
	if o := cfg.VPN.OpenVPN; o != nil && !o.Disabled {
		vpn[o.Interface] = true
	}
	var out []string
	if cfg.Policy != nil {
		for _, z := range cfg.Policy.Zones {
			if slices.ContainsFunc(z.Interfaces, func(i string) bool { return vpn[i] }) {
				out = append(out, z.Name)
			}
		}
	}
	return out
}

// Aliases in these queries never reuse a column name: ClickHouse resolves a name in WHERE to the
// alias first, so "anyIf(user, ...) AS user" would break a user filter.
type gen struct {
	q      Querier
	p      Period
	top    int
	sc     Scope
	device string // the device condition: one appliance or the fleet's devices
	params map[string]string
	// where narrows the summaries (usage_1h, sites_1h); alertWhere ids_alerts.
	where, alertWhere string
	n                 int
}

func (g *gen) param(name, typ, v string) string {
	g.params[name] = v
	return "{" + name + ":" + typ + "}"
}

func (g *gen) array(name string, vs []string) string {
	q := make([]string, len(vs))
	for i, v := range vs {
		q[i] = "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
	}
	return g.param(name, "Array(String)", "["+strings.Join(q, ",")+"]")
}

// filters builds the WHERE clauses of the template's clients, users and zones.
func (g *gen) filters(r appconfig.Report) {
	base := g.device + " AND ts >= {from:DateTime('UTC')} AND ts < {to:DateTime('UTC')}"
	g.where, g.alertWhere = base, base
	if len(r.Clients) > 0 {
		var on, alert []string
		for _, c := range r.Clients {
			lo, hi, ok := addrRange(c)
			if !ok {
				continue
			}
			g.n++
			l := g.param(fmt.Sprintf("lo%d", g.n), "String", lo)
			h := g.param(fmt.Sprintf("hi%d", g.n), "String", hi)
			on = append(on, fmt.Sprintf("client_addr BETWEEN toIPv6(%s) AND toIPv6(%s)", l, h))
			alert = append(alert, fmt.Sprintf("src_addr BETWEEN toIPv6(%[1]s) AND toIPv6(%[2]s) OR dst_addr BETWEEN toIPv6(%[1]s) AND toIPv6(%[2]s)", l, h))
		}
		g.where += " AND (" + strings.Join(on, " OR ") + ")"
		g.alertWhere += " AND (" + strings.Join(alert, " OR ") + ")"
	}
	if len(r.Users) > 0 {
		g.where += " AND user IN " + g.array("users", r.Users)
	}
	if len(r.Zones) > 0 {
		z := g.array("zones", r.Zones)
		g.where += " AND zone IN " + z
		g.alertWhere += " AND (in_zone IN " + z + " OR out_zone IN " + z + ")"
	}
}

// addrRange is the first and last address of an address or network, IPv4 as IPv4-mapped
// IPv6 (how the tables store it).
func addrRange(s string) (string, string, bool) {
	pfx, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return "", "", false
		}
		pfx = netip.PrefixFrom(a, a.BitLen())
	}
	pfx = pfx.Masked()
	lo := pfx.Addr()
	b := lo.AsSlice()
	for i := pfx.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	hi, _ := netip.AddrFromSlice(b)
	m := func(a netip.Addr) string { return netip.AddrFrom16(a.As16()).String() }
	return m(lo), m(hi), true
}

func (g *gen) rows(ctx context.Context, sql string, dst any) error {
	return g.q.Query(ctx, sql, g.params, dst)
}

func u(v uint64) string { return strconv.FormatUint(v, 10) }

// display shows an IPv4-mapped address as IPv4.
func display(a string) string {
	if p, err := netip.ParseAddr(a); err == nil {
		return p.Unmap().String()
	}
	return a
}

func (g *gen) summary(ctx context.Context, out *Report) error {
	var t []struct {
		Down    uint64 `json:"down"`
		Up      uint64 `json:"up"`
		Clients uint64 `json:"clients"`
		Users   uint64 `json:"users"`
		Denied  uint64 `json:"denied"`
	}
	err := g.rows(ctx, `SELECT sum(bytes_down) AS down, sum(bytes_up) AS up, uniqExact(client_addr) AS clients,
  uniqExactIf(user, user != '') AS users, sum(denied) AS denied FROM usage_1h WHERE `+g.where, &t)
	if err != nil {
		return err
	}
	if len(t) == 1 {
		s := t[0]
		out.Summary = [][2]string{
			{"Download", HumanBytes(s.Down)}, {"Upload", HumanBytes(s.Up)},
			{"Clients", u(s.Clients)}, {"Users", u(s.Users)}, {"Blocked connections", u(s.Denied)},
		}
	}
	return nil
}

func (g *gen) bandwidth(ctx context.Context, s *Section) error {
	bucket := "formatDateTime(ts, '%Y-%m-%d', {tz:String})"
	if g.p.Kind == "daily" {
		bucket = "formatDateTime(ts, '%Y-%m-%d %H', 'UTC')"
	}
	var rs []struct {
		B    string `json:"b"`
		Down uint64 `json:"down"`
		Up   uint64 `json:"up"`
	}
	if err := g.rows(ctx, "SELECT "+bucket+" AS b, sum(bytes_down) AS down, sum(bytes_up) AS up FROM usage_1h WHERE "+g.where+" GROUP BY b", &rs); err != nil {
		return err
	}
	by := map[string][2]uint64{}
	for _, r := range rs {
		by[r.B] = [2]uint64{r.Down, r.Up}
	}
	labels, keys := g.p.buckets()
	c := &Chart{Labels: labels, Series: []string{"Download", "Upload"}, Values: [][]float64{make([]float64, len(keys)), make([]float64, len(keys))}}
	head := "Day"
	if g.p.Kind == "daily" {
		head = "Hour"
	}
	s.Columns = []Column{{head, Text}, {"Download", Bytes}, {"Upload", Bytes}, {"Total", Bytes}}
	for i, k := range keys {
		v := by[k]
		c.Values[0][i], c.Values[1][i] = float64(v[0]), float64(v[1])
		label := k
		if g.p.Kind == "daily" {
			label = labels[i] + ":00"
		}
		s.Rows = append(s.Rows, []string{label, u(v[0]), u(v[1]), u(v[0] + v[1])})
	}
	s.Chart = c
	return nil
}

// clients lists the top clients. In a fleet a client is an address on one appliance: the
// same private address behind two appliances is two clients.
func (g *gen) clients(ctx context.Context, s *Section) error {
	var rs []struct {
		Device string `json:"dev"`
		Addr   string `json:"addr"`
		User   string `json:"uname"`
		Down   uint64 `json:"down"`
		Up     uint64 `json:"up"`
		Flows  uint64 `json:"flows"`
	}
	err := g.rows(ctx, `SELECT device_id AS dev, IPv6NumToString(client_addr) AS addr, anyIf(user, user != '') AS uname, sum(bytes_down) AS down,
  sum(bytes_up) AS up, sum(flows) AS flows FROM usage_1h WHERE `+g.where+`
GROUP BY device_id, client_addr ORDER BY down + up DESC LIMIT {top:UInt32}`, &rs)
	if err != nil {
		return err
	}
	names := map[[2]string]string{}
	if len(rs) > 0 {
		addrs := make([]string, len(rs))
		for i, r := range rs {
			addrs[i] = r.Addr
		}
		var ns []struct {
			Device string `json:"dev"`
			Addr   string `json:"addr"`
			Name   string `json:"name"`
		}
		if err := g.rows(ctx, `SELECT device_id AS dev, IPv6NumToString(ip) AS addr, argMax(hostname, updated_at) AS name FROM client_identity
WHERE `+g.device+` AND has(`+g.array("addrs", addrs)+`, IPv6NumToString(ip)) GROUP BY device_id, ip`, &ns); err != nil {
			return err
		}
		for _, n := range ns {
			names[[2]string{n.Device, n.Addr}] = n.Name
		}
	}
	s.Columns = []Column{{"Client", Text}, {"Name", Text}, {"User", Text}, {"Download", Bytes}, {"Upload", Bytes}, {"Connections", Count}}
	if g.sc.Fleet() {
		s.Columns = append([]Column{{"Appliance", Text}}, s.Columns...)
	}
	for _, r := range rs {
		row := []string{display(r.Addr), names[[2]string{r.Device, r.Addr}], r.User, u(r.Down), u(r.Up), u(r.Flows)}
		if g.sc.Fleet() {
			row = append([]string{g.deviceName(r.Device)}, row...)
		}
		s.Rows = append(s.Rows, row)
	}
	return nil
}

func (g *gen) deviceName(id string) string {
	if n := g.sc.DeviceNames[id]; n != "" {
		return n
	}
	return id
}

// appliances lists each appliance's traffic in a fleet report (ADR-0116).
func (g *gen) appliances(ctx context.Context, s *Section) error {
	if !g.sc.Fleet() {
		s.Note = "Only fleet reports list appliances."
		return nil
	}
	var rs []struct {
		Device  string `json:"dev"`
		Down    uint64 `json:"down"`
		Up      uint64 `json:"up"`
		Clients uint64 `json:"clients"`
		Flows   uint64 `json:"flows"`
		Denied  uint64 `json:"denied"`
	}
	if err := g.rows(ctx, `SELECT device_id AS dev, sum(bytes_down) AS down, sum(bytes_up) AS up, uniqExact(client_addr) AS clients,
  sum(flows) AS flows, sum(denied) AS denied FROM usage_1h WHERE `+g.where+` GROUP BY device_id`, &rs); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, r := range rs {
		seen[r.Device] = true
	}
	for _, id := range g.sc.Devices { // appliances without traffic are listed too
		if !seen[id] {
			rs = append(rs, struct {
				Device  string `json:"dev"`
				Down    uint64 `json:"down"`
				Up      uint64 `json:"up"`
				Clients uint64 `json:"clients"`
				Flows   uint64 `json:"flows"`
				Denied  uint64 `json:"denied"`
			}{Device: id})
		}
	}
	sort.SliceStable(rs, func(i, j int) bool {
		if a, b := rs[i].Down+rs[i].Up, rs[j].Down+rs[j].Up; a != b {
			return a > b
		}
		return g.deviceName(rs[i].Device) < g.deviceName(rs[j].Device)
	})
	s.Note = "Traffic through each appliance in the period; appliances that sent no records show zero."
	s.Columns = []Column{{"Appliance", Text}, {"Download", Bytes}, {"Upload", Bytes}, {"Clients", Count}, {"Connections", Count}, {"Blocked", Count}}
	for _, r := range rs {
		s.Rows = append(s.Rows, []string{g.deviceName(r.Device), u(r.Down), u(r.Up), u(r.Clients), u(r.Flows), u(r.Denied)})
	}
	return nil
}

func (g *gen) users(ctx context.Context, s *Section, extra, note string) error {
	where := g.where + " AND user != ''"
	if extra != "" {
		where += " AND " + extra
	}
	var rs []struct {
		User    string `json:"user"`
		Clients uint64 `json:"clients"`
		Down    uint64 `json:"down"`
		Up      uint64 `json:"up"`
		First   string `json:"first"`
		Last    string `json:"last"`
	}
	err := g.rows(ctx, `SELECT user, uniqExact(client_addr) AS clients, sum(bytes_down) AS down, sum(bytes_up) AS up,
  formatDateTime(min(ts), '%Y-%m-%d %H:00', {tz:String}) AS first, formatDateTime(max(ts), '%Y-%m-%d %H:00', {tz:String}) AS last
FROM usage_1h WHERE `+where+` GROUP BY user ORDER BY down + up DESC LIMIT {top:UInt32}`, &rs)
	if err != nil {
		return err
	}
	s.Note = note
	s.Columns = []Column{{"User", Text}, {"Clients", Count}, {"Download", Bytes}, {"Upload", Bytes}, {"First seen", Text}, {"Last seen", Text}}
	for _, r := range rs {
		s.Rows = append(s.Rows, []string{r.User, u(r.Clients), u(r.Down), u(r.Up), r.First, r.Last})
	}
	return nil
}

func (g *gen) applications(ctx context.Context, s *Section) error {
	var rs []struct {
		App      string `json:"app"`
		Category string `json:"category"`
		Clients  uint64 `json:"clients"`
		Down     uint64 `json:"down"`
		Up       uint64 `json:"up"`
	}
	err := g.rows(ctx, `SELECT app, anyIf(app_category, app_category != '') AS category, uniqExact(client_addr) AS clients,
  sum(bytes_down) AS down, sum(bytes_up) AS up FROM usage_1h WHERE `+g.where+`
GROUP BY app ORDER BY down + up DESC LIMIT {top:UInt32}`, &rs)
	if err != nil {
		return err
	}
	s.Columns = []Column{{"Application", Text}, {"Category", Text}, {"Clients", Count}, {"Download", Bytes}, {"Upload", Bytes}}
	for _, r := range rs {
		if r.App == "" {
			r.App = "Unidentified"
		}
		s.Rows = append(s.Rows, []string{r.App, r.Category, u(r.Clients), u(r.Down), u(r.Up)})
	}
	return nil
}

func (g *gen) categories(ctx context.Context, s *Section) error {
	var rs []struct {
		Category string `json:"category"`
		Sites    uint64 `json:"sites"`
		Clients  uint64 `json:"clients"`
		Bytes    uint64 `json:"bytes"`
		Denied   uint64 `json:"denied"`
	}
	err := g.rows(ctx, `SELECT arrayJoin(categories) AS category, uniqExact(site) AS sites, uniqExact(client_addr) AS clients,
  sum(bytes) AS bytes, sum(denied) AS denied FROM sites_1h WHERE `+g.where+`
GROUP BY category ORDER BY bytes DESC LIMIT {top:UInt32}`, &rs)
	if err != nil {
		return err
	}
	s.Note = "Sites by the web categories they are listed in (a site can be in several)."
	s.Columns = []Column{{"Category", Text}, {"Sites", Count}, {"Clients", Count}, {"Traffic", Bytes}, {"Blocked", Count}}
	for _, r := range rs {
		s.Rows = append(s.Rows, []string{r.Category, u(r.Sites), u(r.Clients), u(r.Bytes), u(r.Denied)})
	}
	return nil
}

func (g *gen) sites(ctx context.Context, s *Section) error {
	var rs []struct {
		Site       string   `json:"site"`
		Categories []string `json:"categories"`
		Clients    uint64   `json:"clients"`
		Bytes      uint64   `json:"bytes"`
		Flows      uint64   `json:"flows"`
	}
	err := g.rows(ctx, `SELECT site, groupUniqArrayArray(categories) AS categories, uniqExact(client_addr) AS clients,
  sum(bytes) AS bytes, sum(flows) AS flows FROM sites_1h WHERE `+g.where+`
GROUP BY site ORDER BY bytes DESC LIMIT {top:UInt32}`, &rs)
	if err != nil {
		return err
	}
	s.Note = "Encrypted sites by the name the client asked for (TLS server name), as their registrable domain."
	s.Columns = []Column{{"Site", Text}, {"Categories", Text}, {"Clients", Count}, {"Traffic", Bytes}, {"Connections", Count}}
	for _, r := range rs {
		sort.Strings(r.Categories)
		s.Rows = append(s.Rows, []string{r.Site, strings.Join(r.Categories, ", "), u(r.Clients), u(r.Bytes), u(r.Flows)})
	}
	return nil
}

func (g *gen) blocked(ctx context.Context, s *Section) error {
	type row struct {
		Name    string `json:"name"`
		Denied  uint64 `json:"n"`
		Clients uint64 `json:"clients"`
	}
	var apps, sites []row
	if err := g.rows(ctx, `SELECT if(app = '', 'Unidentified', app) AS name, sum(denied) AS n, uniqExactIf(client_addr, denied > 0) AS clients
FROM usage_1h WHERE `+g.where+` GROUP BY name HAVING n > 0 ORDER BY n DESC LIMIT {top:UInt32}`, &apps); err != nil {
		return err
	}
	if err := g.rows(ctx, `SELECT site AS name, sum(denied) AS n, uniqExactIf(client_addr, denied > 0) AS clients
FROM sites_1h WHERE `+g.where+` GROUP BY name HAVING n > 0 ORDER BY n DESC LIMIT {top:UInt32}`, &sites); err != nil {
		return err
	}
	type kinded struct {
		row
		kind string
	}
	var all []kinded
	for _, r := range apps {
		all = append(all, kinded{r, "Application"})
	}
	for _, r := range sites {
		all = append(all, kinded{r, "Site"})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Denied > all[j].Denied })
	if len(all) > g.top {
		all = all[:g.top]
	}
	s.Note = "Connections the firewall policy denied or rejected, by application and by site."
	s.Columns = []Column{{"Kind", Text}, {"Application or site", Text}, {"Blocked", Count}, {"Clients", Count}}
	for _, r := range all {
		s.Rows = append(s.Rows, []string{r.kind, r.Name, u(r.Denied), u(r.Clients)})
	}
	return nil
}

func (g *gen) threats(ctx context.Context, s *Section, userFiltered bool) error {
	var rs []struct {
		Signature string `json:"signature"`
		Severity  uint8  `json:"sev"`
		Category  string `json:"cat"`
		Alerts    uint64 `json:"alerts"`
		Blocked   uint64 `json:"blocked"`
		Sources   uint64 `json:"sources"`
	}
	where := strings.ReplaceAll(g.alertWhere, "ts >= {from:DateTime('UTC')} AND ts < {to:DateTime('UTC')}",
		"ts >= toDateTime64({from:DateTime('UTC')}, 3) AND ts < toDateTime64({to:DateTime('UTC')}, 3)")
	err := g.rows(ctx, `SELECT signature, min(severity) AS sev, any(category) AS cat, count() AS alerts,
  countIf(action = 'blocked') AS blocked, uniqExact(src_addr) AS sources FROM ids_alerts WHERE `+where+`
GROUP BY signature ORDER BY sev, alerts DESC LIMIT {top:UInt32}`, &rs)
	if err != nil {
		return err
	}
	s.Note = "IDS/IPS alerts by signature, most severe first (1 = high)."
	if userFiltered {
		s.Note += " Alerts are not filtered by user."
	}
	s.Columns = []Column{{"Signature", Text}, {"Severity", Count}, {"Category", Text}, {"Alerts", Count}, {"Blocked", Count}, {"Sources", Count}}
	for _, r := range rs {
		s.Rows = append(s.Rows, []string{r.Signature, strconv.Itoa(int(r.Severity)), r.Category, u(r.Alerts), u(r.Blocked), u(r.Sources)})
	}
	return nil
}

// HumanBytes formats a byte count (1024-based, as the web interface does).
func HumanBytes(b uint64) string {
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	v := float64(b)
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", b)
	}
	if v < 10 {
		return fmt.Sprintf("%.2f %s", v, units[i])
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}
