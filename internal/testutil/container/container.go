// SPDX-License-Identifier: MIT

// Package container runs test containers with the podman or docker CLI (design §10). It has no
// dependencies: each call is one CLI command. SESLMTP_CONTAINER_ENGINE picks the engine ("podman" or
// "docker"); otherwise podman is used if it is on PATH, else docker.
//
// Containers publish their ports on 127.0.0.1 only, get files copied in before they start (no bind
// mounts, so no SELinux relabelling), and are removed when the test ends.
package container

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Label marks every container this package creates.
const Label = "io.github.bshaw.ses-lmtp-bridge.test=1"

// File is a file copied into the container before it starts.
type File struct {
	Path     string // absolute path in the container
	Contents []byte
	Mode     int64 // permission bits; 0 means 0o644
	UID, GID int
}

// Spec describes a container.
type Spec struct {
	Image string
	// Args follow the image on the command line (the container's command or entrypoint arguments).
	Args []string
	// Ports are container TCP ports to publish on 127.0.0.1, each on a free host port.
	Ports []int
	Files []File
	// Options are extra `create` options, before the image.
	Options []string
	// Env holds NAME=value environment variables for the container. Only the names go on the command
	// line; the engine reads the values from its own environment, so secrets stay out of argv.
	Env []string
}

// Container is a running container.
type Container struct {
	t      testing.TB
	engine string
	id     string

	mu     sync.Mutex
	redact []string
}

// Engine errors.
var (
	ErrEngine   = errors.New("container: SESLMTP_CONTAINER_ENGINE must be podman or docker")
	ErrNoEngine = errors.New("container: neither podman nor docker is on PATH")
)

// Engine returns the container CLI to use.
func Engine() (string, error) {
	switch e := os.Getenv("SESLMTP_CONTAINER_ENGINE"); e {
	case "podman", "docker":
		return e, nil
	case "":
	default:
		return "", fmt.Errorf("%w, not %q", ErrEngine, e)
	}
	for _, e := range []string{"podman", "docker"} {
		if _, err := exec.LookPath(e); err == nil {
			return e, nil
		}
	}
	return "", ErrNoEngine
}

// Start creates the container, copies the files in, starts it and registers its removal with t.Cleanup.
// It fails the test on any error.
func Start(tb testing.TB, s Spec) *Container {
	tb.Helper()
	engine, err := Engine()
	if err != nil {
		tb.Fatal(err)
	}
	args := []string{
		"create", "--label", Label, "--cap-drop", "all", "--security-opt", "no-new-privileges",
		"--pull", "missing",
	}
	for _, p := range s.Ports {
		args = append(args, "--publish", "127.0.0.1::"+strconv.Itoa(p))
	}
	var env []string
	for _, kv := range s.Env {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			tb.Fatalf("container: Env entry without NAME=: %d bytes", len(kv))
		}
		args = append(args, "--env", name)
		env = append(env, kv)
	}
	args = append(args, s.Options...)
	args = append(args, s.Image)
	args = append(args, s.Args...)
	c := &Container{t: tb, engine: engine}
	tb.Cleanup(c.remove)
	cli := func(args ...string) ([]byte, error) { return runEnv(engine, nil, env, args...) }
	if err := c.launch(cli, args, s.Files); err != nil {
		tb.Fatalf("container: start %s: %v", s.Image, err)
	}
	return c
}

// launchAttempts is how many containers launch creates, at most, before it gives up on finding a free host port.
const launchAttempts = 5

// launch creates the container with args, copies the files in and starts it. cli runs every engine command but the
// copy. Podman picks the free host ports when it creates the container but binds them only when it starts it, so
// another process can take one in between. The container keeps its ports, so launch then replaces it with a new
// one. Any other error is final.
func (c *Container) launch(cli func(args ...string) ([]byte, error), args []string, files []File) error {
	c.t.Helper()
	for attempt := 1; ; attempt++ {
		out, err := cli(args...)
		if err != nil {
			return err
		}
		c.id = strings.TrimSpace(string(out))
		if len(files) > 0 {
			c.copyIn(files)
		}
		_, err = cli("start", c.id)
		if err == nil || attempt == launchAttempts || !portTaken(err) {
			return err
		}
		c.t.Logf("container: host port taken before the start, attempt %d of %d", attempt, launchAttempts)
		if _, err := cli("rm", "--force", "--volumes", c.id); err != nil {
			return err
		}
		c.id = ""
	}
}

// portTaken reports whether a start failed because a host port is in use. rootlessport and docker write the system
// error in lower case, pasta with a capital.
func portTaken(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "address already in use")
}

// Addr is the 127.0.0.1 host address that publishes the container's TCP port.
func (c *Container) Addr(port int) string {
	c.t.Helper()
	out, err := run(c.engine, nil, "port", c.id, strconv.Itoa(port)+"/tcp")
	if err != nil {
		c.t.Fatalf("container: port %d: %v", port, err)
	}
	for line := range strings.Lines(string(out)) {
		addr := strings.TrimSpace(line)
		if host, _, err := net.SplitHostPort(addr); err == nil && host == "127.0.0.1" {
			return addr
		}
	}
	c.t.Fatalf("container: port %d is not published on 127.0.0.1", port)
	return ""
}

// ReadFile reads a regular file from the container, which need not have a shell or coreutils.
func (c *Container) ReadFile(path string) ([]byte, error) {
	out, err := run(c.engine, nil, "cp", c.id+":"+path, "-")
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(bytes.NewReader(out))
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("container: read %s: %w", path, err)
		}
		if h.Typeflag == tar.TypeReg {
			return io.ReadAll(tr)
		}
	}
}

// Exec runs a command in the container, with stdin if it isn't nil, and returns its stdout. The error
// carries stderr.
func (c *Container) Exec(stdin io.Reader, args ...string) ([]byte, error) {
	cmd := []string{"exec"}
	if stdin != nil {
		cmd = append(cmd, "--interactive")
	}
	return run(c.engine, stdin, append(append(cmd, c.id), args...)...)
}

// Kill sends the container's main process a signal, such as "TERM" or "KILL".
func (c *Container) Kill(signal string) {
	c.t.Helper()
	if _, err := run(c.engine, nil, "kill", "--signal", signal, c.id); err != nil {
		c.t.Fatalf("container: kill --signal %s: %v", signal, err)
	}
}

// Running reports whether the container is still running.
func (c *Container) Running() bool {
	c.t.Helper()
	out, err := run(c.engine, nil, "inspect", "--format", "{{.State.Running}}", c.id)
	if err != nil {
		c.t.Fatalf("container: inspect: %v", err)
	}
	return strings.TrimSpace(string(out)) == "true"
}

// Wait waits up to timeout for the container to stop and returns its exit code. It fails the test if the
// container is still running then.
func (c *Container) Wait(timeout time.Duration) int {
	c.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		out, err := run(c.engine, nil, "inspect", "--format", "{{.State.Running}} {{.State.ExitCode}}", c.id)
		if err != nil {
			c.t.Fatalf("container: inspect: %v", err)
		}
		running, code, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
		if running == "false" {
			n, err := strconv.Atoi(code)
			if err != nil {
				c.t.Fatalf("container: exit code %q: %v", code, err)
			}
			return n
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("container: still running after %v\n%s", timeout, c.Logs())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// WaitFile polls ReadFile until the file exists and complete accepts its contents, or the timeout passes.
// complete guards against reading a file while it is still being written; nil accepts any contents.
func (c *Container) WaitFile(path string, timeout time.Duration, complete func([]byte) bool) []byte {
	c.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		b, err := c.ReadFile(path)
		if err == nil && (complete == nil || complete(b)) {
			return b
		}
		if err == nil {
			err = errIncomplete
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("container: %s not complete within %v: %v\n%s", path, timeout, err, c.Logs())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

var errIncomplete = errors.New("contents incomplete")

// Redact replaces secret with "[redacted]" in everything Logs returns from now on.
func (c *Container) Redact(secret string) {
	if secret == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.redact = append(c.redact, secret)
}

// Logs returns the container's stdout and stderr, interleaved, for failure messages, with every Redact
// value replaced.
func (c *Container) Logs() string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	switch c.engine {
	case "docker":
		cmd = exec.CommandContext(ctx, "docker", "logs", c.id)
	default:
		cmd = exec.CommandContext(ctx, "podman", "logs", c.id)
	}
	out, err := cmd.CombinedOutput()
	s := string(out)
	if err != nil {
		s += "\n(logs: " + err.Error() + ")"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.redact {
		s = strings.ReplaceAll(s, r, "[redacted]")
	}
	return s
}

func (c *Container) copyIn(files []File) {
	c.t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		mode := f.Mode
		if mode == 0 {
			mode = 0o644
		}
		h := &tar.Header{
			Typeflag: tar.TypeReg, Name: strings.TrimPrefix(f.Path, "/"), Mode: mode,
			Size: int64(len(f.Contents)), Uid: f.UID, Gid: f.GID, ModTime: time.Now(),
		}
		if err := tw.WriteHeader(h); err != nil {
			c.t.Fatal(err)
		}
		if _, err := tw.Write(f.Contents); err != nil {
			c.t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		c.t.Fatal(err)
	}
	if _, err := run(c.engine, &buf, "cp", "-", c.id+":/"); err != nil {
		c.t.Fatalf("container: copy files: %v", err)
	}
}

func (c *Container) remove() {
	if c.id == "" {
		return // never created
	}
	if c.t.Failed() {
		c.t.Logf("container %s logs:\n%s", c.id, c.Logs())
	}
	if _, err := run(c.engine, nil, "rm", "--force", "--volumes", c.id); err != nil {
		c.t.Errorf("container: remove: %v", err)
	}
}

// run runs one engine command with a timeout and returns its stdout. The error carries stderr.
func run(engine string, stdin io.Reader, args ...string) ([]byte, error) {
	return runEnv(engine, stdin, nil, args...)
}

// runEnv is run with extra environment variables for the engine CLI.
func runEnv(engine string, stdin io.Reader, env []string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	switch engine {
	case "docker":
		cmd = exec.CommandContext(ctx, "docker", args...)
	default:
		cmd = exec.CommandContext(ctx, "podman", args...)
	}
	cmd.Stdin = stdin
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", engine, args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}
