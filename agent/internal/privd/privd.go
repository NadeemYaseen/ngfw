// Package privd is the agent's privileged helper (OS-06 step B, ADR-0158). It runs as root in
// gencore-privd.service and does a closed set of operations for the agent over a unix socket:
// read, write and remove the engines' files, and start, stop and reload the engines' units.
// What is allowed comes from the render engines' compiled-in declarations (render.Engine.Owns
// and Unit), never from the request.
//
// Protocol: one JSON request per line, {"op": "...", "args": {...}}, answered by one JSON line,
// {"ok": true, "content": ...} or {"error": {"code": "...", "message": "...", "exit_code": n}}.
// Only the agent's uid is served (SO_PEERCRED).
package privd

import (
	"syscall"

	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/ipsec"
	"github.com/gencore/ngfw/agent/internal/netns"
	"github.com/gencore/ngfw/agent/internal/pppoe"
	"github.com/gencore/ngfw/agent/internal/render"
)

// MaxRequest bounds one request line: the largest engine file (a Suricata configuration with
// its thresholds) is well under a megabyte.
const MaxRequest = 8 << 20

// Operations.
const (
	OpRead   = "files.read"
	OpWrite  = "files.write"
	OpRemove = "files.remove"
	OpOwn    = "files.own"
	OpUnit   = "unit"
	// OpSocket opens a socket in a namespace and passes it (SCM_RIGHTS) with the answer (B2).
	OpSocket = "netns.socket"
	// OpControl connects to an engine's control socket (ctlsock.Paths) and passes the connected
	// descriptor with the answer (B4, ADR-0165): the engines keep their sockets' owners and modes.
	OpControl = "control.connect"
	// Namespace operations that a passed socket cannot do (B2): netlink through a library that
	// opens its own sockets, tun ioctls and sysctls, and /proc/net.
	OpHostRoutes    = "hostroute.sync"
	OpTunnels       = "tunnels.sync"
	OpXFRMList      = "xfrm.list"
	OpPPPoESessions = "pppoe.sessions"
	// OpExec runs a command that matches a compiled-in template (B3, commands.go).
	OpExec = "exec"
)

// MaxOutput bounds a command's output returned to the agent. A command runs for at most
// MaxExecTimeout (an OS update writes a whole slot), DefaultExecTimeout when the call gives none.
const (
	MaxOutput          = 1 << 20
	DefaultExecTimeout = 2 * time.Minute
	MaxExecTimeout     = 2 * time.Hour
)

// Unit actions.
const (
	UnitReloadOrRestart = "reload-or-restart"
	UnitRestart         = "restart"
	UnitStart           = "start"
	UnitStop            = "stop"
)

// Request is one call.
type Request struct {
	Op   string          `json:"op"`
	Args json.RawMessage `json:"args"`
}

// File is a file in a request (render.File on the wire).
type File struct {
	Path    string `json:"path"`
	Content []byte `json:"content,omitempty"`
	Mode    uint32 `json:"mode,omitempty"`
	Group   string `json:"group,omitempty"`
}

// PathArgs names one file.
type PathArgs struct {
	Path string `json:"path"`
}

// FilesArgs carries files to write or own.
type FilesArgs struct {
	Files []File `json:"files"`
}

// UnitArgs is a unit action.
type UnitArgs struct {
	Action string `json:"action"`
	Unit   string `json:"unit"`
}

// SocketArgs asks for a socket of Kind in the namespace at Netns.
type SocketArgs struct {
	Netns string     `json:"netns"`
	Kind  netns.Kind `json:"kind"`
}

// NetnsArgs names the namespace of a namespace operation, with its data.
type NetnsArgs struct {
	Netns   string             `json:"netns"`
	Routes  []hostroute.Route  `json:"routes,omitempty"`
	Rules   []hostroute.Rule   `json:"rules,omitempty"`
	Tunnels []hostroute.Tunnel `json:"tunnels,omitempty"`
}

// ExecArgs is a command to run. Combined returns standard error with standard output (as
// exec.Cmd.CombinedOutput); otherwise standard output only. Timeout is in seconds
// (DefaultExecTimeout when 0, at most MaxExecTimeout).
type ExecArgs struct {
	Argv     []string `json:"argv"`
	Combined bool     `json:"combined,omitempty"`
	Timeout  int      `json:"timeout,omitempty"`
}

// Response answers a call.
type Response struct {
	OK      bool   `json:"ok,omitempty"`
	Content []byte `json:"content,omitempty"`
	Error   *Error `json:"error,omitempty"`
}

// Error is a refused or failed call. Code "not_found" is a file that does not exist; "exit" a
// systemctl or command that failed with exit status Exit; "no_program" a command that is not
// installed; "denied" a path, group, mode, unit, namespace or command outside the policy;
// "invalid" a malformed request; "failed" anything else.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Exit    int    `json:"exit_code,omitempty"`
}

func (e *Error) Error() string { return "privd: " + e.Message }

// ExitCode is systemctl's exit status for code "exit" (render tells a unit that is not
// installed by it), else 0.
func (e *Error) ExitCode() int { return e.Exit }

// Unwrap makes "no_program" an exec.ErrNotFound, as running the command here would have been.
func (e *Error) Unwrap() error {
	if e.Code == "no_program" {
		return exec.ErrNotFound
	}
	return nil
}

// Policy is what privd allows: the engines' declared paths and their units, and the
// namespaces sockets may be opened in.
type Policy struct {
	owned []render.Owned
	units []string
	netns []string
}

// WithNetns allows sockets in the namespaces at paths (the data-plane namespace).
func (p Policy) WithNetns(paths ...string) Policy {
	p.netns = append(slices.Clone(p.netns), paths...)
	return p
}

// PolicyFor builds the policy from the appliance's engines.
func PolicyFor(engines []render.Engine) Policy {
	var p Policy
	for _, e := range engines {
		p.owned = append(p.owned, e.Owns()...)
		if !slices.Contains(p.units, e.Unit()) {
			p.units = append(p.units, e.Unit())
		}
	}
	return p
}

// allows reports whether path may be written with group.
func (p Policy) allows(path, group string) bool {
	for _, o := range p.owned {
		if o.Covers(path, group) {
			return true
		}
	}
	return false
}

// Units lists the units privd controls.
func (p Policy) Units() []string { return slices.Clone(p.units) }

// Server serves the agent.
type Server struct {
	Policy Policy
	// Files does the file work (render.LocalFiles{Root: "/"} on the appliance).
	Files render.LocalFiles
	// Services controls units (render.Systemd on the appliance).
	Services render.ServiceManager
	// UID is the only peer served.
	UID    int
	Logger *slog.Logger
	// Timeout bounds one unit action (default 60 s).
	Timeout time.Duration
	// Commands is what OpExec's template slots may hold (B3).
	Commands CommandPolicy
	// Transient runs each command as a transient unit of PID 1 (systemd-run --wait --pipe), not
	// as privd's child: an OS update mounts and writes block devices, ip netns exec unshares a
	// mount namespace, and none of that belongs in privd's own sandbox. privd checks the
	// command; the unit runs it as root, as the agent ran it before (ADR-0158 B3).
	Transient bool
	// Controls are the control sockets OpControl connects to (default ctlsock.Paths).
	Controls []string
}

// transient wraps argv in systemd-run. RuntimeMaxSec ends the unit at the deadline even if
// systemd-run is gone; the description names the program for the journal.
func transient(argv []string, timeout time.Duration) []string {
	return append([]string{"systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--service-type=exec",
		"--property=RuntimeMaxSec=" + strconv.Itoa(int(timeout/time.Second)),
		"--description=gencore-privd: " + filepath.Base(argv[0]), "--"}, argv...)
}

// Serve accepts connections on l until ctx ends.
func (s *Server) Serve(ctx context.Context, l *net.UnixListener) error {
	if s.Logger == nil {
		s.Logger = slog.Default()
	}
	if s.Timeout <= 0 {
		s.Timeout = time.Minute
	}
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.conn(ctx, c)
		}()
	}
}

// peerUID returns the uid of the process at the other end.
func peerUID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return -1, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) { cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return -1, err
	}
	if serr != nil {
		return -1, serr
	}
	return int(cred.Uid), nil
}

func (s *Server) conn(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	uid, err := peerUID(c)
	if err != nil || uid != s.UID {
		s.Logger.Warn("privd: connection refused", "uid", uid, "err", err)
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 64<<10), MaxRequest)
	for sc.Scan() {
		resp, fd := s.handle(ctx, sc.Bytes())
		b, err := json.Marshal(resp)
		if err != nil {
			return
		}
		b = append(b, '\n')
		if fd >= 0 {
			_, _, err = c.WriteMsgUnix(b, unix.UnixRights(fd), nil)
			_ = unix.Close(fd) // the agent holds its own copy now
		} else {
			_, err = c.Write(b)
		}
		if err != nil {
			return
		}
	}
}

func decodeStrict(raw json.RawMessage, v any) error {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

func fail(code, format string, a ...any) Response {
	return Response{Error: &Error{Code: code, Message: fmt.Sprintf(format, a...)}}
}

// handle runs one request.
func (s *Server) handle(ctx context.Context, line []byte) (Response, int) {
	var req Request
	d := json.NewDecoder(strings.NewReader(string(line)))
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil {
		return fail("invalid", "bad request: %v", err), -1
	}
	if req.Op == OpSocket {
		var a SocketArgs
		if err := decodeStrict(req.Args, &a); err != nil {
			return fail("invalid", "%s: %v", req.Op, err), -1
		}
		if !slices.Contains(s.Policy.netns, a.Netns) {
			return fail("denied", "%s: namespace %q is not allowed", req.Op, a.Netns), -1
		}
		if _, _, _, ok := a.Kind.Params(); !ok {
			return fail("denied", "%s: socket kind %q is not allowed", req.Op, a.Kind), -1
		}
		fd, err := netns.Local(ctx, a.Netns, a.Kind)
		if err != nil {
			return fail("failed", "%v", err), -1
		}
		return Response{OK: true}, fd
	}
	if req.Op == OpControl {
		var a PathArgs
		if err := decodeStrict(req.Args, &a); err != nil {
			return fail("invalid", "%s: %v", req.Op, err), -1
		}
		controls := s.Controls
		if controls == nil {
			controls = ctlsock.Paths
		}
		if !slices.Contains(controls, a.Path) {
			return fail("denied", "%s: %q is not a control socket privd connects to", req.Op, a.Path), -1
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		c, err := ctlsock.Local(cctx, a.Path)
		cancel()
		if err != nil {
			return fail("failed", "%v", err), -1
		}
		fd, err := dupConn(c)
		_ = c.Close()
		if err != nil {
			return fail("failed", "%s: %v", req.Op, err), -1
		}
		return Response{OK: true}, fd
	}
	switch req.Op {
	case OpHostRoutes, OpTunnels, OpXFRMList, OpPPPoESessions:
		return s.handleNetns(req), -1
	case OpExec:
		return s.handleExec(ctx, req), -1
	}
	return s.handleFiles(ctx, req), -1
}

// handleExec runs a command that matches a template, without a shell.
func (s *Server) handleExec(ctx context.Context, req Request) Response {
	var a ExecArgs
	if err := decodeStrict(req.Args, &a); err != nil {
		return fail("invalid", "%s: %v", req.Op, err)
	}
	if len(a.Argv) == 0 {
		return fail("invalid", "%s: no command", req.Op)
	}
	if err := s.Commands.commandAllowed(a.Argv); err != nil {
		return fail("denied", "%v", err)
	}
	timeout := DefaultExecTimeout
	if a.Timeout > 0 {
		timeout = min(time.Duration(a.Timeout)*time.Second, MaxExecTimeout)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := a.Argv
	if s.Transient {
		argv = transient(argv, timeout)
	}
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...) //nolint:gosec // a compiled-in template, checked above
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &capped{b: &stdout}
	cmd.Stderr = &capped{b: &stderr}
	if a.Combined {
		cmd.Stderr = cmd.Stdout
	}
	err := cmd.Run()
	s.Logger.Info("privd: command", "argv", a.Argv, "err", err)
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			msg := strings.TrimSpace(stderr.String())
			if a.Combined || msg == "" {
				msg = err.Error()
			}
			return Response{Content: stdout.Bytes(), Error: &Error{Code: "exit", Message: msg, Exit: ee.ExitCode()}}
		}
		if errors.Is(err, exec.ErrNotFound) {
			return fail("no_program", "%s: %v", a.Argv[0], err)
		}
		return fail("failed", "%v", err)
	}
	return Response{OK: true, Content: stdout.Bytes()}
}

// capped keeps the first MaxOutput bytes written to it and drops the rest.
type capped struct{ b *bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if room := MaxOutput - c.b.Len(); room > 0 {
		c.b.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// handleNetns runs an operation in an allowed namespace. The agent decides the routes and
// tunnels of the data-plane namespace, which is its own (ADR-0158 §4); privd only refuses
// another namespace.
func (s *Server) handleNetns(req Request) Response {
	var a NetnsArgs
	if err := decodeStrict(req.Args, &a); err != nil {
		return fail("invalid", "%s: %v", req.Op, err)
	}
	if !slices.Contains(s.Policy.netns, a.Netns) {
		return fail("denied", "%s: namespace %q is not allowed", req.Op, a.Netns)
	}
	var out any
	var err error
	switch req.Op {
	case OpHostRoutes:
		err = hostroute.SyncNetns(a.Netns, a.Routes, a.Rules)
	case OpTunnels:
		err = hostroute.SyncTunnels(a.Netns, a.Tunnels)
	case OpXFRMList:
		out, err = ipsec.XFRM{Netns: a.Netns}.SAs()
	case OpPPPoESessions:
		var b []byte
		if b, err = pppoe.ReadProcNetPPPoE(a.Netns); err == nil {
			return Response{OK: true, Content: b}
		}
	}
	if err != nil {
		return fail("failed", "%v", err)
	}
	if out == nil {
		return Response{OK: true}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return fail("failed", "%v", err)
	}
	return Response{OK: true, Content: b}
}

// handleFiles runs a file or unit request.
func (s *Server) handleFiles(ctx context.Context, req Request) Response {
	switch req.Op {
	case OpRead:
		var a PathArgs
		if err := decodeStrict(req.Args, &a); err != nil {
			return fail("invalid", "%s: %v", req.Op, err)
		}
		if !s.Policy.allows(a.Path, "") {
			return fail("denied", "%s: %q is not an engine file", req.Op, a.Path)
		}
		if err := s.noSymlink(a.Path); err != nil {
			return fail("denied", "%s: %v", req.Op, err)
		}
		b, err := s.Files.Read(a.Path)
		if errors.Is(err, fs.ErrNotExist) {
			return fail("not_found", "%s does not exist", a.Path)
		} else if err != nil {
			return fail("failed", "%v", err)
		}
		return Response{OK: true, Content: b}
	case OpWrite, OpOwn:
		var a FilesArgs
		if err := decodeStrict(req.Args, &a); err != nil {
			return fail("invalid", "%s: %v", req.Op, err)
		}
		files := make([]render.File, 0, len(a.Files))
		for _, f := range a.Files {
			if !s.Policy.allows(f.Path, f.Group) {
				return fail("denied", "%s: %q (group %q) is not an engine file", req.Op, f.Path, f.Group)
			}
			if f.Mode&^0o644 != 0 {
				return fail("denied", "%s: mode %o of %q: engine files are at most 0644", req.Op, f.Mode, f.Path)
			}
			if err := s.noSymlink(f.Path); err != nil {
				return fail("denied", "%s: %v", req.Op, err)
			}
			files = append(files, render.File{Path: f.Path, Content: f.Content, Mode: fs.FileMode(f.Mode), Group: f.Group})
		}
		var err error
		if req.Op == OpWrite {
			err = s.Files.Write(files)
			s.Logger.Info("privd: engine files written", "files", len(files))
		} else {
			err = s.Files.Own(files)
		}
		if err != nil {
			return fail("failed", "%v", err)
		}
		return Response{OK: true}
	case OpRemove:
		var a PathArgs
		if err := decodeStrict(req.Args, &a); err != nil {
			return fail("invalid", "%s: %v", req.Op, err)
		}
		if !s.Policy.allows(a.Path, "") {
			return fail("denied", "%s: %q is not an engine file", req.Op, a.Path)
		}
		if err := s.noSymlink(a.Path); err != nil {
			return fail("denied", "%s: %v", req.Op, err)
		}
		if err := s.Files.Remove(a.Path); err != nil {
			return fail("failed", "%v", err)
		}
		return Response{OK: true}
	case OpUnit:
		var a UnitArgs
		if err := decodeStrict(req.Args, &a); err != nil {
			return fail("invalid", "%s: %v", req.Op, err)
		}
		if !slices.Contains(s.Policy.units, a.Unit) {
			return fail("denied", "unit %q is not an engine's", a.Unit)
		}
		act := map[string]func(context.Context, string) error{
			UnitReloadOrRestart: s.Services.ReloadOrRestart, UnitRestart: s.Services.Restart,
			UnitStart: s.Services.Start, UnitStop: s.Services.Stop,
		}[a.Action]
		if act == nil {
			return fail("invalid", "unknown unit action %q", a.Action)
		}
		cctx, cancel := context.WithTimeout(ctx, s.Timeout)
		defer cancel()
		if err := act(cctx, a.Unit); err != nil {
			var ec interface{ ExitCode() int }
			if errors.As(err, &ec) {
				return Response{Error: &Error{Code: "exit", Message: err.Error(), Exit: ec.ExitCode()}}
			}
			return fail("failed", "%v", err)
		}
		s.Logger.Info("privd: unit action", "action", a.Action, "unit", a.Unit)
		return Response{OK: true}
	default:
		return fail("invalid", "unknown operation %q", req.Op)
	}
}

// noSymlink refuses a path whose file or any directory on the way is a symbolic link: the
// agent must not be able to point an engine path at another file. The directories are root's,
// so they cannot change between the check and the write.
func (s *Server) noSymlink(path string) error {
	root := s.Files.Root
	if root == "" {
		root = "/"
	}
	cur := root
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s: %s is a symbolic link", path, cur)
		}
	}
	return nil
}

// dupConn duplicates a connection's descriptor, so that it outlives the connection's close.
func dupConn(c net.Conn) (int, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return -1, fmt.Errorf("not a file-backed connection")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd, derr := -1, error(nil)
	if err := raw.Control(func(f uintptr) { fd, derr = unix.Dup(int(f)) }); err != nil {
		return -1, err
	}
	return fd, derr
}
