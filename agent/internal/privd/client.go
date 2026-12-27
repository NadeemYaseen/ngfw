package privd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"sync"
	"time"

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
				return nil, resp.Error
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
