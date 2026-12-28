package cloudboot

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// MetadataURL is the link-local metadata service of AWS and GCP.
const MetadataURL = "http://169.254.169.254"

// Client reads a metadata service. Base is MetadataURL outside tests; Wait bounds the retries of
// the first request (the management lease can still be on its way).
type Client struct {
	Base string
	HTTP *http.Client
	Wait time.Duration
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	// No proxy: the service is link-local.
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil,
		DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext}}
}

// errNotFound is a 404: the item is absent (user data not given).
var errNotFound = errors.New("not found")

func (c *Client) do(ctx context.Context, method, path string, hdr map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxUserData+1))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, errNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s %s: HTTP %d", method, path, resp.StatusCode)
	}
	return body, nil
}

// first retries fn until it succeeds or Wait passes.
func (c *Client) first(ctx context.Context, fn func() error) error {
	deadline := time.Now().Add(c.Wait)
	for {
		err := fn()
		if err == nil || errors.Is(err, errNotFound) || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// AWS reads EC2's instance metadata with IMDSv2 (a session token).
func (c *Client) AWS(ctx context.Context) (Meta, error) {
	m := Meta{Kind: AWS, NTP: []string{"169.254.169.123"}}
	var token string
	err := c.first(ctx, func() error {
		b, err := c.do(ctx, http.MethodPut, "/latest/api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "300"})
		token = strings.TrimSpace(string(b))
		return err
	})
	if err != nil {
		return m, fmt.Errorf("EC2 metadata (IMDSv2 token): %w", err)
	}
	h := map[string]string{"X-aws-ec2-metadata-token": token}
	get := func(p string) (string, error) {
		b, err := c.do(ctx, http.MethodGet, p, h)
		return strings.TrimSpace(string(b)), err
	}
	if m.InstanceID, err = get("/latest/meta-data/instance-id"); err != nil {
		return m, fmt.Errorf("EC2 metadata: instance-id: %w", err)
	}
	m.Hostname, _ = get("/latest/meta-data/local-hostname")
	switch b, err := c.do(ctx, http.MethodGet, "/latest/user-data", h); {
	case errors.Is(err, errNotFound):
	case err != nil:
		return m, fmt.Errorf("EC2 metadata: user-data: %w", err)
	default:
		m.UserData = b
	}
	macs, err := get("/latest/meta-data/network/interfaces/macs/")
	if err != nil {
		return m, fmt.Errorf("EC2 metadata: network interfaces: %w", err)
	}
	for _, line := range strings.Fields(macs) {
		mac := strings.TrimSuffix(line, "/")
		base := "/latest/meta-data/network/interfaces/macs/" + mac + "/"
		n := NIC{MAC: mac}
		idx, err := get(base + "device-number")
		if err != nil {
			return m, fmt.Errorf("EC2 metadata: %s device-number: %w", mac, err)
		}
		if n.Index, err = strconv.Atoi(idx); err != nil {
			return m, fmt.Errorf("EC2 metadata: %s device-number %q", mac, idx)
		}
		// An interface without an address yet (ip, cidr empty) fails later only if it has a role.
		ips, _ := get(base + "local-ipv4s")
		cidr, _ := get(base + "subnet-ipv4-cidr-block")
		if ip, err := netip.ParseAddr(strings.Fields(ips + " ")[0]); err == nil {
			if sn, err := netip.ParsePrefix(cidr); err == nil && sn.Contains(ip) {
				n.Address = netip.PrefixFrom(ip, sn.Bits())
				// The VPC router is the subnet's base address + 1.
				n.Gateway = sn.Masked().Addr().Next()
			}
		}
		m.NICs = append(m.NICs, n)
	}
	return m, nil
}

// gcpNIC is one entry of GCE's network-interfaces list.
type gcpNIC struct {
	MAC        string `json:"mac"`
	IP         string `json:"ip"`
	Subnetmask string `json:"subnetmask"`
	Gateway    string `json:"gateway"`
}

// GCP reads Compute Engine's metadata server.
func (c *Client) GCP(ctx context.Context) (Meta, error) {
	m := Meta{Kind: GCP, NTP: []string{"metadata.google.internal"}}
	h := map[string]string{"Metadata-Flavor": "Google"}
	get := func(p string) ([]byte, error) { return c.do(ctx, http.MethodGet, "/computeMetadata/v1/"+p, h) }
	var id []byte
	err := c.first(ctx, func() error {
		var err error
		id, err = get("instance/id")
		return err
	})
	if err != nil {
		return m, fmt.Errorf("GCE metadata: instance/id: %w", err)
	}
	m.InstanceID = strings.TrimSpace(string(id))
	if b, err := get("instance/hostname"); err == nil {
		m.Hostname = strings.TrimSpace(string(b))
	}
	switch b, err := get("instance/attributes/user-data"); {
	case errors.Is(err, errNotFound):
	case err != nil:
		return m, fmt.Errorf("GCE metadata: user-data: %w", err)
	default:
		m.UserData = b
	}
	b, err := get("instance/network-interfaces/?recursive=true")
	if err != nil {
		return m, fmt.Errorf("GCE metadata: network interfaces: %w", err)
	}
	var list []gcpNIC
	if err := json.Unmarshal(b, &list); err != nil {
		return m, fmt.Errorf("GCE metadata: network interfaces: %w", err)
	}
	for i, g := range list {
		n := NIC{Index: i, MAC: g.MAC}
		ip, err1 := netip.ParseAddr(g.IP)
		mask, err2 := netip.ParseAddr(g.Subnetmask)
		if err1 == nil && err2 == nil && mask.Is4() {
			if bits := maskBits(mask); bits > 0 {
				n.Address = netip.PrefixFrom(ip, bits)
			}
		}
		n.Gateway, _ = netip.ParseAddr(g.Gateway)
		m.NICs = append(m.NICs, n)
	}
	return m, nil
}

// maskBits is a contiguous IPv4 netmask's length, or 0.
func maskBits(mask netip.Addr) int {
	b := mask.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n := 0
	for v&0x80000000 != 0 {
		n++
		v <<= 1
	}
	if v != 0 {
		return 0
	}
	return n
}

// Seed reads a mounted NoCloud seed directory (user-data, meta-data).
func Seed(dir string) (Meta, error) {
	m := Meta{Kind: NoCloud}
	md, err := os.ReadFile(filepath.Join(dir, "meta-data"))
	if err != nil {
		return m, fmt.Errorf("NoCloud seed: %w", err)
	}
	sc := bufio.NewScanner(strings.NewReader(string(md)))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "instance-id":
			m.InstanceID = v
		case "local-hostname":
			m.Hostname = v
		}
	}
	ud, err := os.ReadFile(filepath.Join(dir, "user-data"))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return m, fmt.Errorf("NoCloud seed: %w", err)
	default:
		if len(ud) > MaxUserData {
			return m, fmt.Errorf("NoCloud seed: user-data is over %d KiB", MaxUserData>>10)
		}
		m.UserData = ud
	}
	return m, nil
}
