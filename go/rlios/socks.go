package rlios

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// serveSOCKS answers SOCKS5 CONNECT and UDP ASSOCIATE on listener (RFC 1928) with the per-launch
// user/password (RFC 1929) and dials through dial: the bridge for transports that hand back a network
// stack, not a SOCKS port of their own (AIVPN: aivpn-client's own SOCKS mode on Android answers both).
// Returns when ctx ends or the listener closes.
func serveSOCKS(ctx context.Context, listener net.Listener, user, pass string, dial func(context.Context, string, string) (net.Conn, error)) {
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		if socksTCPLive.Add(1) > socksTCPAll {
			socksTCPLive.Add(-1)
			_ = conn.Close()
			continue
		}
		go func() {
			defer socksTCPLive.Add(-1)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			target, udp, err := socksHandshake(conn, user, pass)
			if err != nil {
				return
			}
			if udp {
				_ = conn.SetDeadline(time.Time{})
				socksUDP(ctx, conn, dial)
				return
			}
			dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			remote, err := dial(dialCtx, "tcp", target)
			cancel()
			if err != nil {
				_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
				return
			}
			defer remote.Close()
			if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
				return
			}
			_ = conn.SetDeadline(time.Time{})
			done := make(chan struct{}, 2)
			go func() { socksCopy(remote, conn); closeWrite(remote); done <- struct{}{} }()
			go func() { socksCopy(conn, remote); closeWrite(conn); done <- struct{}{} }()
			select {
			case <-done:
				// One side closed its writing half: the other gets a while to finish, not forever.
				select {
				case <-done:
				case <-ctx.Done():
				case <-time.After(socksHalfCloseWait):
				}
			case <-ctx.Done():
			}
		}()
	}
}

const socksHalfCloseWait = 2 * time.Minute

// socksTCPAll bounds the bridge's TCP connections; each holds two copy buffers and its goroutines.
const socksTCPAll = 512

var socksTCPLive atomic.Int32

var socksBuffers = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

// socksCopy is io.Copy with a pooled buffer half io.Copy's size (it lives in the extension's 50 MB).
func socksCopy(dst io.Writer, src io.Reader) {
	b := socksBuffers.Get().(*[]byte)
	defer socksBuffers.Put(b)
	// The wrappers hide ReadFrom and WriteTo, which would take a buffer of their own.
	_, _ = io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, *b)
}

// socksUDP relays an UDP ASSOCIATE while its TCP connection lives: datagrams from the client's loopback
// address go out through dial("udp", target), one socket per target, and replies come back with the
// target's address in the SOCKS header.
func socksUDP(ctx context.Context, control net.Conn, dial func(context.Context, string, string) (net.Conn, error)) {
	// Each association holds its relay buffer, socket and goroutines: their number is bounded too.
	if socksUDPAssocLive.Add(1) > socksUDPAllAssocs {
		socksUDPAssocLive.Add(-1)
		_, _ = control.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer socksUDPAssocLive.Add(-1)
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_, _ = control.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer relay.Close()
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(reply[8:], uint16(relay.LocalAddr().(*net.UDPAddr).Port))
	if _, err := control.Write(reply); err != nil {
		return
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		// The association ends with its TCP connection (RFC 1928 section 7).
		_, _ = io.Copy(io.Discard, control)
		cancel()
	}()
	go func() {
		<-run.Done()
		_ = relay.Close()
	}()
	// One entry per target. Dialing goes on in the background (a name to resolve must not hold the other
	// targets); datagrams that come meanwhile wait in pending, a few at most. A target idle for
	// socksUDPIdle is dropped, so a long association does not run out of its socksUDPTargets.
	type udpTarget struct {
		conn    net.Conn
		pending [][]byte
		last    time.Time
	}
	var (
		mu      sync.Mutex
		client  *net.UDPAddr
		targets = map[string]*udpTarget{}
	)
	// unqueue gives up a target's waiting datagrams (under mu).
	unqueue := func(t *udpTarget) [][]byte {
		pending := t.pending
		t.pending = nil
		for _, p := range pending {
			socksUDPQueued.Add(-int64(len(p)))
		}
		return pending
	}
	defer func() {
		mu.Lock()
		for _, t := range targets {
			unqueue(t)
			if t.conn != nil {
				_ = t.conn.Close()
			}
		}
		socksUDPLive.Add(-int32(len(targets)))
		targets = map[string]*udpTarget{}
		mu.Unlock()
	}()
	forward := func(target string, header []byte, t *udpTarget) {
		dialCtx, stop := context.WithTimeout(run, 20*time.Second)
		remote, err := dial(dialCtx, "udp", target)
		stop()
		mu.Lock()
		if err != nil || run.Err() != nil || targets[target] != t {
			if targets[target] == t {
				delete(targets, target)
				socksUDPLive.Add(-1)
			}
			unqueue(t)
			mu.Unlock()
			if remote != nil {
				_ = remote.Close()
			}
			return
		}
		t.conn = remote
		pending := unqueue(t)
		mu.Unlock()
		for _, p := range pending {
			_, _ = remote.Write(p)
		}
		// One buffer: the reply is read behind the room its SOCKS header takes.
		out := make([]byte, len(header)+socksUDPDatagram)
		copy(out, header)
		for {
			_ = remote.SetReadDeadline(time.Now().Add(socksUDPIdle))
			m, err := remote.Read(out[len(header):])
			if err != nil {
				mu.Lock()
				idle := time.Since(t.last) >= socksUDPIdle
				if ne, ok := err.(net.Error); ok && ne.Timeout() && !idle {
					mu.Unlock()
					continue
				}
				if targets[target] == t {
					delete(targets, target)
					socksUDPLive.Add(-1)
				}
				mu.Unlock()
				_ = remote.Close()
				return
			}
			mu.Lock()
			to := client
			t.last = time.Now()
			mu.Unlock()
			_, _ = relay.WriteToUDP(out[:len(header)+m], to)
		}
	}
	buf := make([]byte, 262+socksUDPDatagram)
	for {
		n, from, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !from.IP.IsLoopback() {
			continue
		}
		target, header, payload, ok := socksUDPHeader(buf[:n])
		if !ok {
			continue
		}
		mu.Lock()
		client = from
		t := targets[target]
		if t == nil {
			if len(targets) >= socksUDPTargets || socksUDPLive.Add(1) > socksUDPAllTargets {
				if len(targets) < socksUDPTargets {
					socksUDPLive.Add(-1)
				}
				mu.Unlock()
				continue
			}
			t = &udpTarget{}
			targets[target] = t
			// header is a copy (socksUDPHeader); the payload lives in buf, which the next read reuses.
			go forward(target, header, t)
		}
		t.last = time.Now()
		conn := t.conn
		if conn == nil && len(t.pending) < 8 {
			if socksUDPQueued.Add(int64(len(payload))) <= socksUDPAllQueued {
				t.pending = append(t.pending, append([]byte(nil), payload...))
			} else {
				socksUDPQueued.Add(-int64(len(payload)))
			}
		}
		mu.Unlock()
		if conn != nil {
			_, _ = conn.Write(payload)
		}
	}
}

const socksUDPIdle = 2 * time.Minute

const socksUDPTargets = 256

// The extension lives in 50 MB: every association and every target holds one buffer of socksUDPDatagram,
// and socksUDPAllTargets bounds the targets of all associations together (sing-box opens one association
// per UDP flow). 16 KiB covers DNS with EDNS, QUIC and WireGuard; a larger datagram is cut.
const (
	socksUDPDatagram   = 16 << 10
	socksUDPAllTargets = 192
	socksUDPAllAssocs  = 128
	socksUDPAllQueued  = 1 << 20 // bytes waiting for their targets' dials, all associations together
)

var socksUDPQueued atomic.Int64

var socksUDPLive, socksUDPAssocLive atomic.Int32

// socksUDPHeader splits a SOCKS5 UDP datagram: target host:port, the header to answer with, the payload.
// Fragments are not supported (FRAG != 0 is dropped, as the RFC allows).
func socksUDPHeader(b []byte) (string, []byte, []byte, bool) {
	if len(b) < 4 || b[2] != 0 {
		return "", nil, nil, false
	}
	var host string
	end := 0
	switch b[3] {
	case 1:
		end = 4 + 4
		if len(b) < end+2 {
			return "", nil, nil, false
		}
		host = net.IP(b[4:end]).String()
	case 4:
		end = 4 + 16
		if len(b) < end+2 {
			return "", nil, nil, false
		}
		host = net.IP(b[4:end]).String()
	case 3:
		if len(b) < 5 {
			return "", nil, nil, false
		}
		end = 5 + int(b[4])
		if len(b) < end+2 || b[4] == 0 {
			return "", nil, nil, false
		}
		host = string(b[5:end])
	default:
		return "", nil, nil, false
	}
	port := binary.BigEndian.Uint16(b[end : end+2])
	header := append([]byte(nil), b[:end+2]...)
	return net.JoinHostPort(host, strconv.Itoa(int(port))), header, b[end+2:], true
}

func closeWrite(c net.Conn) {
	if w, ok := c.(interface{ CloseWrite() error }); ok {
		_ = w.CloseWrite()
	} else {
		_ = c.Close()
	}
}

// socksHandshake reads the greeting, the authentication and a CONNECT or UDP ASSOCIATE request; it
// returns host:port (for UDP ASSOCIATE the client's own, unused) and whether it is UDP ASSOCIATE.
func socksHandshake(conn net.Conn, user, pass string) (string, bool, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 5 {
		return "", false, errors.New("not socks5")
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", false, err
	}
	want := byte(0)
	if user != "" || pass != "" {
		want = 2
	}
	found := false
	for _, m := range methods {
		found = found || m == want
	}
	if !found {
		_, _ = conn.Write([]byte{5, 0xff})
		return "", false, errors.New("no acceptable method")
	}
	if _, err := conn.Write([]byte{5, want}); err != nil {
		return "", false, err
	}
	if want == 2 {
		var ver [1]byte
		if _, err := io.ReadFull(conn, ver[:]); err != nil || ver[0] != 1 {
			return "", false, errors.New("bad auth version")
		}
		u, err := readShort(conn)
		if err != nil {
			return "", false, err
		}
		p, err := readShort(conn)
		if err != nil {
			return "", false, err
		}
		ok := subtle.ConstantTimeCompare(u, []byte(user)) == 1 && subtle.ConstantTimeCompare(p, []byte(pass)) == 1
		if !ok {
			_, _ = conn.Write([]byte{1, 1})
			return "", false, errors.New("bad credentials")
		}
		if _, err := conn.Write([]byte{1, 0}); err != nil {
			return "", false, err
		}
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 5 {
		return "", false, errors.New("bad request")
	}
	if req[1] != 1 && req[1] != 3 {
		_, _ = conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", false, errors.New("only CONNECT and UDP ASSOCIATE")
	}
	var host string
	switch req[3] {
	case 1, 4:
		ip := make([]byte, map[byte]int{1: 4, 4: 16}[req[3]])
		if _, err := io.ReadFull(conn, ip); err != nil {
			return "", false, err
		}
		host = net.IP(ip).String()
	case 3:
		name, err := readShort(conn)
		if err != nil {
			return "", false, err
		}
		host = string(name)
	default:
		return "", false, errors.New("bad address type")
	}
	var port [2]byte
	if _, err := io.ReadFull(conn, port[:]); err != nil {
		return "", false, err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), req[1] == 3, nil
}

func readShort(r io.Reader) ([]byte, error) {
	var n [1]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, n[0])
	_, err := io.ReadFull(r, b)
	return b, err
}
