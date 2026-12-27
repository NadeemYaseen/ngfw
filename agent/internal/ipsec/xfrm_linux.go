package ipsec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	gcnetns "github.com/gencore/ngfw/agent/internal/netns"
)

// XFRM reads the ESP SAs charon installs in a network namespace's kernel (ADR-0077 §1: with
// `policies = no` the kernel holds the SAs but never uses them).
type XFRM struct {
	// Netns is the namespace path (/run/netns/dataplane).
	Netns string
	// List replaces the local netlink dump (privd's xfrm.list once the agent runs without
	// root, ADR-0158); nil: dump here.
	List func() ([]KernelSA, error)
}

// SAs lists the namespace's ESP SAs, mapped to VPP's algorithms.
func (x XFRM) SAs() ([]KernelSA, error) {
	if x.List != nil {
		return x.List()
	}
	ns, err := netns.GetFromPath(x.Netns)
	if err != nil {
		return nil, fmt.Errorf("xfrm: namespace %s: %w", x.Netns, err)
	}
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns, unix.NETLINK_XFRM)
	if err != nil {
		return nil, fmt.Errorf("xfrm: netlink in %s: %w", x.Netns, err)
	}
	defer h.Close()
	states, err := h.XfrmStateList(netlink.FAMILY_ALL)
	if err != nil {
		return nil, fmt.Errorf("xfrm: list SAs: %w", err)
	}
	out := make([]KernelSA, 0, len(states))
	for _, s := range states {
		if s.Proto != netlink.XFRM_PROTO_ESP || s.Mode != netlink.XFRM_MODE_TUNNEL {
			continue
		}
		out = append(out, kernelSA(s))
	}
	return out, nil
}

func addrOf(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

func kernelSA(s netlink.XfrmState) KernelSA {
	k := KernelSA{SPI: uint32(s.Spi), Src: addrOf(s.Src), Dst: addrOf(s.Dst), ReqID: uint32(s.Reqid), AddTime: s.Statistics.AddTime}
	k.SA.SPI, k.SA.Src, k.SA.Dst, k.SA.ESN = k.SPI, k.Src, k.Dst, s.ESN
	if s.Encap != nil {
		k.SA.UDPSrc, k.SA.UDPDst = uint16(s.Encap.SrcPort), uint16(s.Encap.DstPort)
	}
	if s.ReplayWindow > 0 {
		k.SA.AntiReplay = uint32(s.ReplayWindow)
	}
	var aead, crypt, auth string
	var aeadKey, cryptKey, authKey []byte
	var icv, trunc int
	if s.Aead != nil {
		aead, aeadKey, icv = s.Aead.Name, s.Aead.Key, s.Aead.ICVLen
	}
	if s.Crypt != nil {
		crypt, cryptKey = s.Crypt.Name, s.Crypt.Key
	}
	if s.Auth != nil {
		auth, authKey, trunc = s.Auth.Name, s.Auth.Key, s.Auth.TruncateLen
	}
	if err := kernelAlgorithms(&k.SA, aead, crypt, auth, aeadKey, cryptKey, authKey, icv, trunc); err != nil {
		k.Unsupported = err.Error()
	}
	return k
}

// Watch calls notify whenever an SA is added, updated, deleted or expires in the namespace,
// until ctx ends. The socket comes from gcnetns.Socket: opened and bound to the SA groups in
// the namespace by the agent, or by privd once the agent runs without root (ADR-0158).
func (x XFRM) Watch(ctx context.Context, notify func()) error {
	fd, err := gcnetns.Socket(ctx, x.Netns, gcnetns.XFRMEvents)
	if err != nil {
		return fmt.Errorf("xfrm: subscribe in %s: %w", x.Netns, err)
	}
	f := os.NewFile(uintptr(fd), "xfrm-events")
	defer f.Close()
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = f.SetReadDeadline(time.Now())
	}()
	buf := make([]byte, 64<<10)
	for {
		var n int
		var rerr error
		err := raw.Read(func(fd uintptr) bool {
			n, _, rerr = unix.Recvfrom(int(fd), buf, 0)
			return !errors.Is(rerr, unix.EAGAIN)
		})
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			err = rerr
		}
		if errors.Is(err, unix.ENOBUFS) {
			// Events were dropped: something changed, so look again.
			notify()
			continue
		}
		if err != nil {
			return fmt.Errorf("xfrm: receive: %w", err)
		}
		if n > 0 {
			notify()
		}
	}
}
