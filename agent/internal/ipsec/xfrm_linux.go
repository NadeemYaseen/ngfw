package ipsec

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// XFRM reads the ESP SAs charon installs in a network namespace's kernel (ADR-0077 §1: with
// `policies = no` the kernel holds the SAs but never uses them).
type XFRM struct {
	// Netns is the namespace path (/run/netns/dataplane).
	Netns string
}

// SAs lists the namespace's ESP SAs, mapped to VPP's algorithms.
func (x XFRM) SAs() ([]KernelSA, error) {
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
// until ctx ends.
func (x XFRM) Watch(ctx context.Context, notify func()) error {
	ns, err := netns.GetFromPath(x.Netns)
	if err != nil {
		return fmt.Errorf("xfrm: namespace %s: %w", x.Netns, err)
	}
	defer ns.Close()
	cur, err := netns.Get()
	if err != nil {
		return err
	}
	defer cur.Close()
	sock, err := nl.SubscribeAt(ns, cur, unix.NETLINK_XFRM, nl.XFRMNLGRP_SA, nl.XFRMNLGRP_EXPIRE)
	if err != nil {
		return fmt.Errorf("xfrm: subscribe in %s: %w", x.Netns, err)
	}
	go func() {
		<-ctx.Done()
		sock.Close()
	}()
	for {
		msgs, _, err := sock.Receive()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("xfrm: receive: %w", err)
		}
		if len(msgs) > 0 {
			notify()
		}
	}
}
