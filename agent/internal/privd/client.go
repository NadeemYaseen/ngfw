package privd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/ipsec"
	"github.com/gencore/ngfw/agent/internal/netns"
	"github.com/gencore/ngfw/agent/internal/render"
)

// Client calls privd. It implements render.Files and render.ServiceManager, so the render
// pipeline uses it in place of the local file system and systemctl. One call at a time; a
// broken connection (privd restarted) is redialled on the next call.
type Client struct {
	// Path is the socket (/run/gencore/privd.sock).
	Path string
	// Timeout bounds one call (default 90 s: a unit restart can take a minute).
	Timeout time.Duration

	mu   sync.Mutex
	conn net.Conn
	rd   *bufio.Reader
}

var (
	_ render.Files          = (*Client)(nil)
	_ render.ServiceManager = (*Client)(nil)
	_ netns.Opener          = (*Client)(nil).Socket
)

func (c *Client) call(ctx context.Context, op string, args any) (*Response, error) {
	a, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	line, err := json.Marshal(Request{Op: op, Args: a})
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	// A call on a connection privd closed fails on the write or the read; one retry on a new
	// connection covers a privd restart. A failed call is not repeated if privd may have done it.
	for attempt := 0; ; attempt++ {
		if c.conn == nil {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "unix", c.Path)
			if err != nil {
				return nil, fmt.Errorf("privd: %w", err)
			}
			c.conn, c.rd = conn, bufio.NewReaderSize(conn, 64<<10)
		}
		_ = c.conn.SetDeadline(deadline)
		_, werr := c.conn.Write(append(line, '\n'))
		var resp Response
		var rerr error
		if werr == nil {
			var b []byte
			if b, rerr = c.rd.ReadBytes('\n'); rerr == nil {
				rerr = json.Unmarshal(b, &resp)
			}
		}
		if werr == nil && rerr == nil {
			if resp.Error != nil {
				// A failed command's output still comes back (ping to an unreachable host).
				return &resp, resp.Error
			}
			return &resp, nil
		}
		_ = c.conn.Close()
		c.conn = nil
		if werr == nil || attempt > 0 {
			// The request went out: privd may have acted on it.
			return nil, fmt.Errorf("privd: %s: %w", op, firstErr(werr, rerr))
		}
	}
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func wire(files []render.File) []File {
	out := make([]File, len(files))
	for i, f := range files {
		out[i] = File{Path: f.Path, Content: f.Content, Mode: uint32(f.Mode), Group: f.Group}
	}
	return out
}

// Read implements render.Files.
func (c *Client) Read(path string) ([]byte, error) {
	r, err := c.call(context.Background(), OpRead, PathArgs{Path: path})
	if e, ok := err.(*Error); ok && e.Code == "not_found" {
		return nil, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
	}
	if err != nil {
		return nil, err
	}
	return r.Content, nil
}

// Write implements render.Files.
func (c *Client) Write(files []render.File) error {
	_, err := c.call(context.Background(), OpWrite, FilesArgs{Files: wire(files)})
	return err
}

// Remove implements render.Files.
func (c *Client) Remove(path string) error {
	_, err := c.call(context.Background(), OpRemove, PathArgs{Path: path})
	return err
}

// Own implements render.Files.
func (c *Client) Own(files []render.File) error {
	w := wire(files)
	for i := range w {
		w[i].Content, w[i].Mode = nil, 0
	}
	_, err := c.call(context.Background(), OpOwn, FilesArgs{Files: w})
	return err
}

func (c *Client) unit(ctx context.Context, action, unit string) error {
	_, err := c.call(ctx, OpUnit, UnitArgs{Action: action, Unit: unit})
	return err
}

// ReloadOrRestart implements render.ServiceManager.
func (c *Client) ReloadOrRestart(ctx context.Context, unit string) error {
	return c.unit(ctx, UnitReloadOrRestart, unit)
}

// Restart implements render.ServiceManager.
func (c *Client) Restart(ctx context.Context, unit string) error {
	return c.unit(ctx, UnitRestart, unit)
}

// Start implements render.ServiceManager.
func (c *Client) Start(ctx context.Context, unit string) error { return c.unit(ctx, UnitStart, unit) }

// Stop implements render.ServiceManager.
func (c *Client) Stop(ctx context.Context, unit string) error { return c.unit(ctx, UnitStop, unit) }

// Socket opens a socket of kind in the namespace at path through privd (ADR-0158 B2); it is a
// netns.Opener. Each call uses its own connection, so the descriptor arrives with its answer.
func (c *Client) Socket(ctx context.Context, path string, kind netns.Kind) (int, error) {
	return c.fdCall(ctx, OpSocket, SocketArgs{Netns: path, Kind: kind})
}

// DialControl connects to an engine's control socket through privd (ADR-0165); it is a
// ctlsock.DialFunc.
func (c *Client) DialControl(ctx context.Context, path string) (net.Conn, error) {
	fd, err := c.fdCall(ctx, OpControl, PathArgs{Path: path})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	conn, err := net.FileConn(f) // its own duplicate
	if err != nil {
		return nil, fmt.Errorf("privd: %s %s: %w", OpControl, path, err)
	}
	return conn, nil
}

// fdCall makes one call whose answer carries a descriptor (SCM_RIGHTS). Each call uses its own
// connection, so the descriptor arrives with its answer.
func (c *Client) fdCall(ctx context.Context, op string, args any) (int, error) {
	line, err := json.Marshal(struct {
		Op   string `json:"op"`
		Args any    `json:"args"`
	}{op, args})
	if err != nil {
		return -1, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Path)
	if err != nil {
		return -1, fmt.Errorf("privd: %w", err)
	}
	defer conn.Close()
	uc := conn.(*net.UnixConn)
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	_ = uc.SetDeadline(time.Now().Add(timeout))
	if _, err := uc.Write(append(line, '\n')); err != nil {
		return -1, fmt.Errorf("privd: %s: %w", op, err)
	}
	buf := make([]byte, 0, 512)
	oob := make([]byte, unix.CmsgSpace(4))
	fd := -1
	for !bytes.Contains(buf, []byte{'\n'}) {
		chunk := make([]byte, 4096)
		n, oobn, _, _, err := uc.ReadMsgUnix(chunk, oob)
		if oobn > 0 {
			if f, perr := rightsFD(oob[:oobn]); perr == nil && fd < 0 {
				fd = f
			}
		}
		buf = append(buf, chunk[:n]...)
		if err != nil {
			break
		}
		if n == 0 {
			break
		}
	}
	var resp Response
	if err := json.Unmarshal(bytes.TrimSpace(buf), &resp); err != nil {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return -1, fmt.Errorf("privd: %s: bad answer: %w", op, err)
	}
	if resp.Error != nil {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return -1, resp.Error
	}
	if fd < 0 {
		return -1, fmt.Errorf("privd: %s: no descriptor in the answer", op)
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// rightsFD returns the one descriptor of an SCM_RIGHTS message; extra ones are closed.
func rightsFD(oob []byte) (int, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return -1, err
	}
	fd := -1
	for _, m := range msgs {
		fds, err := unix.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		for _, f := range fds {
			if fd < 0 {
				fd = f
			} else {
				_ = unix.Close(f)
			}
		}
	}
	if fd < 0 {
		return -1, fmt.Errorf("no descriptor")
	}
	return fd, nil
}

// SyncHostRoutes mirrors routes and rules into the namespace at path (hostroute.SyncNetns).
func (c *Client) SyncHostRoutes(path string, routes []hostroute.Route, rules []hostroute.Rule) error {
	_, err := c.call(context.Background(), OpHostRoutes, NetnsArgs{Netns: path, Routes: routes, Rules: rules})
	return err
}

// SyncTunnels makes the agent's tunnels in the namespace at path (hostroute.SyncTunnels).
func (c *Client) SyncTunnels(path string, tunnels []hostroute.Tunnel) error {
	_, err := c.call(context.Background(), OpTunnels, NetnsArgs{Netns: path, Tunnels: tunnels})
	return err
}

// XFRMSAs lists the namespace's ESP SAs (ipsec.XFRM.SAs).
func (c *Client) XFRMSAs(path string) ([]ipsec.KernelSA, error) {
	r, err := c.call(context.Background(), OpXFRMList, NetnsArgs{Netns: path})
	if err != nil {
		return nil, err
	}
	var sas []ipsec.KernelSA
	if len(r.Content) > 0 {
		if err := json.Unmarshal(r.Content, &sas); err != nil {
			return nil, fmt.Errorf("privd: %s: %w", OpXFRMList, err)
		}
	}
	return sas, nil
}

// PPPoESessions reads the namespace's /proc/net/pppoe.
func (c *Client) PPPoESessions(path string) ([]byte, error) {
	r, err := c.call(context.Background(), OpPPPoESessions, NetnsArgs{Netns: path})
	if err != nil {
		return nil, err
	}
	return r.Content, nil
}

// Output runs argv through privd and returns its standard output, like exec.Cmd.Output: the
// error has ExitCode() when the command failed. It is a Runner for learned and routestate.
func (c *Client) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	return c.exec(ctx, false, name, args...)
}

// CombinedOutput runs argv through privd and returns standard output and error together.
func (c *Client) CombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	return c.exec(ctx, true, name, args...)
}

// exec runs on a connection of its own: a command can take minutes (an OS update, a
// traceroute), and the shared connection serves the renders meanwhile. The call's deadline is
// the command's (ctx's, else privd's default) plus a margin for privd to answer.
func (c *Client) exec(ctx context.Context, combined bool, name string, args ...string) ([]byte, error) {
	timeout := DefaultExecTimeout
	if d, ok := ctx.Deadline(); ok {
		timeout = max(time.Until(d), time.Second)
	}
	timeout = min(timeout, MaxExecTimeout)
	line, err := json.Marshal(Request{Op: OpExec, Args: mustJSON(ExecArgs{Argv: append([]string{name}, args...), Combined: combined,
		Timeout: int((timeout + time.Second - 1) / time.Second)})})
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Path)
	if err != nil {
		return nil, fmt.Errorf("privd: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(timeout + 10*time.Second))
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("privd: %s: %w", OpExec, err)
	}
	b, err := bufio.NewReaderSize(conn, 64<<10).ReadBytes('\n')
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("privd: %s %s: %w", OpExec, name, err)
	}
	var resp Response
	if err := json.Unmarshal(b, &resp); err != nil {
		return nil, fmt.Errorf("privd: %s: bad answer: %w", OpExec, err)
	}
	if resp.Error != nil {
		return resp.Content, resp.Error
	}
	return resp.Content, nil
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
