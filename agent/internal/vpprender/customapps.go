package vpprender

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vppapi/gdpi"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Custom application signatures (ADR-0120): security.dpi.custom_apps become nDPI custom
// protocols. The agent writes them in nDPI's protocols-file format, one application a line, and
// gdpi rebuilds its nDPI modules with the file.

// CustomApps is the set of custom applications gdpi has loaded. ID identifies the file's content
// (never 0); 0 means none. N is the number of applications; Text is the file (desired side only).
type CustomApps struct {
	ID   uint64
	N    uint32
	Text []byte
}

// RenderCustomApps writes the protocols file of the applications: host, ip/ipv6 and tcp/udp
// elements, then "@Name". The configuration's validation has checked every element.
func RenderCustomApps(apps []appconfig.CustomApp) []byte {
	var b bytes.Buffer
	b.WriteString("# Gencore custom applications (security.dpi.custom_apps), written by gencore-agent (ADR-0120).\n")
	for _, a := range apps {
		var el []string
		for _, h := range a.Hosts {
			el = append(el, `host:"`+h+`"`)
		}
		for _, p := range a.Prefixes {
			pf, err := netip.ParsePrefix(p)
			if err != nil {
				continue
			}
			if pf.Addr().Is4() {
				el = append(el, "ip:"+pf.String())
			} else {
				el = append(el, fmt.Sprintf("ipv6:[%s]/%d", pf.Addr(), pf.Bits()))
			}
		}
		for _, p := range a.Ports {
			proto, lo, hi, ok := appconfig.ParseCustomAppPort(p)
			if !ok {
				continue
			}
			if lo == hi {
				el = append(el, fmt.Sprintf("%s:%d", proto, lo))
			} else {
				el = append(el, fmt.Sprintf("%s:%d-%d", proto, lo, hi))
			}
		}
		if len(el) == 0 {
			continue
		}
		fmt.Fprintf(&b, "%s@%s\n", strings.Join(el, ","), a.Name)
	}
	return b.Bytes()
}

// compileCustomApps sets the desired custom applications: none while DPI is off.
func compileCustomApps(cfg *appconfig.Config, st *State) {
	st.CustomApps = CustomApps{}
	if cfg.Security.DPI.Disabled || len(cfg.Security.DPI.CustomApps) == 0 {
		return
	}
	text := RenderCustomApps(cfg.Security.DPI.CustomApps)
	sum := sha256.Sum256(text)
	id := binary.BigEndian.Uint64(sum[:8])
	if id == 0 {
		id = 1
	}
	st.CustomApps = CustomApps{ID: id, N: uint32(len(cfg.Security.DPI.CustomApps)), Text: text}
}

// lowerCustomApps refuses custom applications when gdpi cannot load them (gdpi before 0.14.0).
func lowerCustomApps(want *State, noCustom bool) appconfig.Problems {
	if !noCustom || want.CustomApps.ID == 0 {
		return nil
	}
	return appconfig.Problems{problem("/security/dpi/custom_apps", "dataplane.custom_apps_unsupported",
		"custom applications need gdpi 0.14.0 or later (gencore-vpp-plugin-gdpi); update the data plane or remove them")}
}

func (g *GoVPP) dumpCustomApps(ctx context.Context, st *State) error {
	r, err := gdpi.NewServiceClient(g.conn).GdpiCustomProtocolsGet(ctx, &gdpi.GdpiCustomProtocolsGet{})
	if isUnknownMsg(err) {
		st.NoCustomApps = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gdpi_custom_protocols_get: %w", err)
	}
	st.CustomApps = CustomApps{ID: r.ID, N: r.NApps}
	return nil
}

// execCustomApps writes the file and has gdpi load it; an empty set unloads (path "").
func (g *GoVPP) execCustomApps(ctx context.Context, op Op) error {
	path := ""
	if op.CustomApps.ID != 0 {
		if g.CustomAppsPath == "" {
			return fmt.Errorf("custom applications: no file path configured")
		}
		if err := writeFileAtomic(g.CustomAppsPath, op.CustomApps.Text); err != nil {
			return fmt.Errorf("custom applications: %w", err)
		}
		path = g.CustomAppsPath
		if g.CustomAppsVPPPath != "" {
			path = g.CustomAppsVPPPath
		}
	}
	if _, err := gdpi.NewServiceClient(g.conn).GdpiCustomProtocolsLoad(ctx, &gdpi.GdpiCustomProtocolsLoad{
		ID: op.CustomApps.ID, NApps: op.CustomApps.N, Path: path}); err != nil {
		return fmt.Errorf("gdpi custom protocols load %q: %w (a name may already be an nDPI application; VPP's log names the problem)", path, err)
	}
	return nil
}

// writeFileAtomic replaces path with data (readable by VPP, which runs as root).
func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".custom-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
