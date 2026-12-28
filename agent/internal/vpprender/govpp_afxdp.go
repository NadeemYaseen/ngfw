package vpprender

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	afxdp "github.com/gencore/ngfw/agent/internal/vppapi/af_xdp"
)

// allQueues asks VPP for a socket on every receive queue of the kernel interface.
const allQueues = 0xffff

// afXDPDevType is the AF_XDP plugin's device class name (sw_interface_details.interface_dev_type).
const afXDPDevType = "AF_XDP interface"

// maxXDPMTU is an AF_XDP port's largest MTU: a frame is one VPP buffer (data-size 2048).
const maxXDPMTU = 1500

// addAFXDP takes a kernel interface into VPP with AF_XDP (ADR-0172): the data ports of a machine
// without an IOMMU, such as a cloud instance, whose NICs stay on the kernel's driver (ena, gve,
// virtio_net). VPP names it <kernel interface>/<instance>; the renderer tags it.
func (g *GoVPP) addAFXDP(ctx context.Context, i Interface) error {
	err := inNetns(g.HostNetns, func() error { return xdpLinkUp(i.Port) })
	if err != nil {
		return fmt.Errorf("af_xdp on %s: %w", i.Port, err)
	}
	// The kernel frees a deleted socket's queue asynchronously: a create right after a delete
	// can find it busy. VPP patch 0019 makes a failed create harmless, so try a few times.
	var r *afxdp.AfXdpCreateV4Reply
	for try := 1; ; try++ {
		r, err = afxdp.NewServiceClient(g.conn).AfXdpCreateV4(ctx, &afxdp.AfXdpCreateV4{HostIf: i.Port,
			RxqNum: allQueues, Mode: afxdp.AF_XDP_API_MODE_AUTO})
		if isUnknownMsg(err) {
			return fmt.Errorf("af_xdp on %s: VPP has no af_xdp plugin (startup.conf plugins)", i.Port)
		}
		if err == nil || try == 3 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if err != nil {
		return fmt.Errorf("af_xdp on %s: %w (VPP's log names the cause)", i.Port, err)
	}
	return g.tag(ctx, r.SwIfIndex, i.Name)
}

// xdpLinkUp readies a kernel interface for VPP's AF_XDP sockets. On an appliance VPP's unit does
// this before VPP starts (install.sh's vpp.service drop-in), and the agent, without CAP_NET_ADMIN,
// only checks; the dev and lab hosts rely on the agent.
func xdpLinkUp(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	a := link.Attrs()
	// An XDP program a stopped VPP left on the interface would keep the new sockets from
	// binding: the agent creates the port only when VPP has none on it, and nothing else runs
	// XDP on a data port.
	if a.Xdp != nil && a.Xdp.Attached {
		if err := netlink.LinkSetXdpFd(link, -1); err != nil {
			return fmt.Errorf("remove the old XDP program (ip link set dev %s xdp off): %w", name, err)
		}
	}
	// VPP does not bring the kernel side up.
	if a.Flags&net.FlagUp == 0 {
		if err := netlink.LinkSetUp(link); err != nil {
			return fmt.Errorf("link up (ip link set dev %s up): %w", name, err)
		}
	}
	return nil
}

// inNetns runs fn in the network namespace at path ("": the current one), on a thread of its own.
// A thread whose namespace cannot be restored stays locked and ends with its goroutine.
func inNetns(path string, fn func() error) error {
	if path == "" {
		return fn()
	}
	target, err := netns.GetFromPath(path)
	if err != nil {
		return fmt.Errorf("namespace %s: %w", path, err)
	}
	defer target.Close()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := netns.Get()
		if err != nil {
			done <- err
			return
		}
		defer orig.Close()
		if err := netns.Set(target); err != nil {
			done <- fmt.Errorf("namespace %s: %w", path, err)
			return
		}
		err = fn()
		if rerr := netns.Set(orig); rerr != nil {
			done <- errors.Join(err, rerr)
			return
		}
		runtime.UnlockOSThread()
		done <- err
	}()
	return <-done
}
