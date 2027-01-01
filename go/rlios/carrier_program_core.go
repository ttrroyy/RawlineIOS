//go:build rlios_core && darwin

package rlios

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// programCarrier runs a native transport linked into RawlineCore as a package (go/patches/
// carrierpatch.py made its Run from the program's main) with the private bridge config file and the
// stdin/stdout control lines RawlineMobile uses for the child process.
type programCarrier struct {
	kind   string
	run    func(args []string, stdin io.Reader, stdout io.Writer) error
	args   func(configPath string) []string
	adjust func(cfg map[string]any)
	// launch, when set, turns the config into flags and a first stdin line instead of a config file
	// (WDTT Plus: flags plus START_CONFIG|<base64url JSON>, as RawlineMobile's CarrierProcess starts it).
	launch func(cfg map[string]any) (args []string, first string, err error)
	// prepare, when set, starts what the transport needs beside it (WDTT Plus: the bound account's TURN helper);
	// its stop runs when the transport ends.
	prepare func(ctx context.Context, cfg map[string]any) (stop func(), err error)

	access   sync.Mutex
	control  *io.PipeWriter
	finished chan struct{}
	result   error
	file     string
	stopAux  func()
}

func registerProgram(kind string, run func([]string, io.Reader, io.Writer) error, args func(string) []string, adjust func(map[string]any)) {
	RegisterCarrier(kind, func() Carrier { return &programCarrier{kind: kind, run: run, args: args, adjust: adjust} })
}

func registerLaunch(kind string, run func([]string, io.Reader, io.Writer) error, launch func(map[string]any) ([]string, string, error)) {
	RegisterCarrier(kind, func() Carrier { return &programCarrier{kind: kind, run: run, launch: launch} })
}

func configFlag(flag string) func(string) []string {
	return func(path string) []string { return []string{flag, path} }
}

// programLaunch makes program starts take turns (Start).
var programLaunch sync.Mutex

func (c *programCarrier) Start(ctx context.Context, spec CarrierSpec, log func(string)) error {
	cfg := spec.PrivateConfig()
	if c.adjust != nil {
		c.adjust(cfg)
	}
	if c.prepare != nil {
		aux, cancel := context.WithCancel(context.Background())
		stop, err := c.prepare(aux, cfg)
		if err != nil {
			cancel()
			return err
		}
		c.access.Lock()
		c.stopAux = func() { stop(); cancel() }
		c.access.Unlock()
		launched := false
		defer func() {
			if !launched {
				c.endAux()
			}
		}()
		defer func() { launched = c.finished != nil }()
	}
	var launchArgs []string
	var first string
	if c.launch != nil {
		var err error
		if launchArgs, first, err = c.launch(cfg); err != nil {
			return err
		}
	}
	file := ""
	if c.launch == nil { // with it nothing reads a file, and its secrets have no business on disk
		var err error
		if file, err = c.writeConfig(cfg); err != nil {
			return err
		}
	}
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	finished := make(chan struct{})
	c.access.Lock()
	c.control, c.finished, c.file = stdinW, finished, file
	c.access.Unlock()
	args := launchArgs
	if c.launch == nil {
		args = c.args(file)
	} else {
		go func() { _, _ = io.WriteString(stdinW, first+"\n") }()
	}
	// The programs are packages of this process: while one starts it sets os.Args, flag.CommandLine and the
	// standard logger (carrierpatch.py), which another starting at once would overwrite before its flags
	// are read. Starts take turns until the start window below ends.
	programLaunch.Lock()
	defer programLaunch.Unlock()
	go func() {
		err := c.run(args, stdinR, stdoutW)
		_ = stdoutW.Close()
		c.access.Lock()
		c.result = err
		stopped := c.control == nil
		c.access.Unlock()
		if !stopped {
			if err == nil {
				err = errors.New("exited")
			}
			log("transport stopped: " + err.Error())
		}
		c.endAux()
		close(finished)
	}()
	var reason atomic.Pointer[string]
	read := make(chan struct{})
	go func() {
		lines := bufio.NewScanner(stdoutR)
		lines.Buffer(make([]byte, 4096), 64*1024)
		for lines.Scan() {
			if line := strings.TrimSpace(lines.Text()); line != "" {
				if said := firstNonEmpty(startupFailure(line), exitReason(line)); said != "" {
					reason.Store(&said)
				}
				log(line)
			}
		}
		close(read)
		_, _ = io.Copy(io.Discard, stdoutR)
	}()
	// What the program said of itself explains more than that it is gone.
	exited := func() error {
		select {
		case <-read:
		case <-time.After(200 * time.Millisecond):
		}
		c.access.Lock()
		defer c.access.Unlock()
		if said := reason.Load(); said != nil {
			return errors.New(*said)
		}
		if c.result == nil {
			return errors.New("exited at start")
		}
		return c.result
	}
	// Wait for the local SOCKS bridge port (when present) to accept connections, so sing-box does not
	// fail early requests with "connection refused" while transports like CSQTT finish TURN setup.
	if spec.SOCKSPort > 0 {
		addr := fmt.Sprintf("127.0.0.1:%d", spec.SOCKSPort)
		deadline := time.NewTimer(15 * time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(150 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-finished:
				err := exited()
				_ = c.Close()
				return err
			case <-ctx.Done():
				_ = c.Close()
				return ctx.Err()
			case <-deadline.C:
				return nil
			case <-tick.C:
				conn, err := net.DialTimeout("tcp4", addr, 150*time.Millisecond)
				if err == nil {
					_ = conn.Close()
					return nil
				}
			}
		}
	}
	select {
	case <-finished:
		err := exited()
		_ = c.Close()
		return err
	case <-time.After(300 * time.Millisecond):
		return nil
	case <-ctx.Done():
		_ = c.Close()
		return ctx.Err()
	}
}

func (c *programCarrier) writeConfig(cfg map[string]any) (string, error) {
	data, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp("", c.kind+"-*.json")
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// Send writes one control line (CAPTCHA_RESULT|..., PAUSE, RESUME, SCREEN_OFF, ...).
func (c *programCarrier) Send(line string) error {
	c.access.Lock()
	control := c.control
	c.access.Unlock()
	if control == nil {
		return errors.New(c.kind + " is not running")
	}
	_, err := io.WriteString(control, line+"\n")
	return err
}

func (c *programCarrier) Close() error {
	c.access.Lock()
	control, finished, file := c.control, c.finished, c.file
	c.control = nil
	c.access.Unlock()
	if control == nil {
		return nil
	}
	if file != "" {
		defer os.Remove(file)
	}
	go func() { _, _ = io.WriteString(control, "STOP\n") }()
	var err error
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		err = errors.New(c.kind + " did not stop in 5 s")
	}
	_ = control.Close()
	return err
}

// endAux stops what prepare started, once.
func (c *programCarrier) endAux() {
	c.access.Lock()
	stop := c.stopAux
	c.stopAux = nil
	c.access.Unlock()
	if stop != nil {
		stop()
	}
}
