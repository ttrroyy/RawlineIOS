//go:build rlios_core && ios && cgo

package rlios

/*
#cgo CFLAGS: -Wno-unused-function
#include <stdint.h>
#include <stdlib.h>

typedef void (*aivpn_ready_callback_t)(const char *host, void *ctx);

// aivpn-ios-core (infosave2007/aivpn crates/aivpn-ios-core), linked into the app and the extension
// as AivpnCore.xcframework.
extern int aivpn_run_tunnel(int tun_fd, const char *server_host, int server_port, const uint8_t *server_key,
	const uint8_t *psk, const uint8_t *cert_bytes, int cert_len, const uint8_t *static_privkey,
	int static_privkey_len, int adaptive_level, aivpn_ready_callback_t on_ready, void *ctx,
	const uint8_t *server_signing_key, const char *polymorphic_base, int share_mask_feedback,
	int receive_mask_hints, const char *country_code, const char *prior_outcomes_json,
	const char *preferred_mask, const char *cached_descriptors_json, const uint8_t *mask_operator_pubkey,
	const char *mask_verify_mode);
extern void aivpn_stop_tunnel(void);
extern void aivpn_clear_pending_stop(void);
extern unsigned int aivpn_get_assigned_vpn_ip(void);
extern int aivpn_cert_was_rejected(void);
extern int aivpn_handshake_was_rejected(void);
extern int aivpn_get_handshake_reject_reason(void);
extern int aivpn_access_retry_seconds(void);

extern void rliosAivpnReady(char *host, void *ctx);

static void rlios_aivpn_ready(const char *host, void *ctx) { rliosAivpnReady((char *)host, ctx); }

static int rlios_aivpn_run(int fd, const char *host, int port, const uint8_t *key, const uint8_t *psk,
	const uint8_t *device, int level, uintptr_t ctx, const uint8_t *signing, const char *poly,
	const char *mask, const uint8_t *mop) {
	return aivpn_run_tunnel(fd, host, port, key, psk, NULL, 0, device, 32, level, rlios_aivpn_ready,
		(void *)ctx, signing, poly, 0, 0, NULL, NULL, mask, NULL, mop, NULL);
}
*/
import "C"

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func init() { RegisterCarrier("aivpn", func() Carrier { return &aivpnCarrier{} }) }

// aivpn-ios-core keeps one session per process (its globals), so one AIVPN carrier runs at a time.
var aivpnRunning sync.Mutex

var (
	aivpnReadyAccess sync.Mutex
	aivpnReadyChans  = map[uintptr]chan struct{}{}
	aivpnReadyNext   uintptr
)

//export rliosAivpnReady
func rliosAivpnReady(host *C.char, ctx unsafe.Pointer) {
	aivpnReadyAccess.Lock()
	ch := aivpnReadyChans[uintptr(ctx)]
	aivpnReadyAccess.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// aivpnCarrier runs aivpn's own iOS core on one end of a datagram socket pair; the other end feeds a
// userspace TCP/IP stack (gVisor, as wireguard-go's netstack) behind the per-launch SOCKS5 bridge, so
// the core routes an AIVPN profile like any other outbound.
type aivpnCarrier struct {
	cancel   context.CancelFunc
	listener net.Listener
	files    []*os.File
	device   tun.Device // set by serve once the session is up; under deviceMu
	deviceMu sync.Mutex
	released sync.Once
	done     chan struct{}
	locked   bool
}

func aivpnDeviceKey() ([]byte, error) {
	dir := dataDir
	if dir == "" {
		dir = os.TempDir()
	}
	path := filepath.Join(dir, "aivpn-device.key")
	if b, err := os.ReadFile(path); err == nil && len(b) == 32 {
		return b, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 248
	b[31] = b[31]&127 | 64
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, err
	}
	return b, nil
}

func (c *aivpnCarrier) Start(ctx context.Context, spec CarrierSpec, log func(string)) error {
	key, err := decodeAivpnKey(str(spec.Config["key"]))
	if err != nil {
		return err
	}
	if !aivpnRunning.TryLock() {
		return errors.New("one AIVPN profile runs at a time")
	}
	c.locked = true
	device, err := aivpnDeviceKey()
	if err != nil {
		c.Close()
		return err
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		c.Close()
		return err
	}
	for _, fd := range fds {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 1<<20)
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	}
	// Non-blocking, so that os.File polls it: closing it then ends the reader, which would otherwise stay in
	// read(2) with its thread for the life of the process.
	_ = syscall.SetNonblock(fds[1], true)
	rust, local := os.NewFile(uintptr(fds[0]), "aivpn-rust"), os.NewFile(uintptr(fds[1]), "aivpn-local")
	c.files = []*os.File{rust, local}
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", spec.SOCKSPort))
	if err != nil {
		c.Close()
		return err
	}
	c.listener = listener
	run, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.done = make(chan struct{})

	ready := make(chan struct{}, 1)
	aivpnReadyAccess.Lock()
	aivpnReadyNext++
	id := aivpnReadyNext
	aivpnReadyChans[id] = ready
	aivpnReadyAccess.Unlock()

	mask, _ := spec.Config["mask"].(string)
	polymorphic, _ := spec.Config["polymorphic"].(bool)
	level, _ := spec.Config["adaptive_level"].(float64)
	if l, ok := spec.Config["adaptive_level"].(int); ok {
		level = float64(l)
	}
	go func() {
		defer close(c.done)
		defer func() {
			aivpnReadyAccess.Lock()
			delete(aivpnReadyChans, id)
			aivpnReadyAccess.Unlock()
		}()
		// The Rust call blocks for the session; it returns 0 on a rekey, which starts a new session.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		host := C.CString(key.Host)
		defer C.free(unsafe.Pointer(host))
		cbytes := func(b []byte) *C.uint8_t {
			if b == nil {
				return nil
			}
			return (*C.uint8_t)(C.CBytes(b))
		}
		serverKey, psk, dev, signing, mop := cbytes(key.ServerKey), cbytes(key.PSK), cbytes(device), cbytes(key.Signing), cbytes(key.MaskOp)
		for _, p := range []*C.uint8_t{serverKey, psk, dev, signing, mop} {
			if p != nil {
				defer C.free(unsafe.Pointer(p))
			}
		}
		var poly, preferred *C.char
		if mask != "" && mask != "auto" {
			if polymorphic {
				poly = C.CString(mask)
				defer C.free(unsafe.Pointer(poly))
			} else {
				preferred = C.CString(mask)
				defer C.free(unsafe.Pointer(preferred))
			}
		}
		C.aivpn_clear_pending_stop()
		for attempt := 0; run.Err() == nil; attempt++ {
			began := time.Now()
			code := C.rlios_aivpn_run(C.int(fds[0]), host, C.int(key.Port), serverKey, psk, dev, C.int(level),
				C.uintptr_t(id), signing, poly, preferred, mop)
			if run.Err() != nil {
				return
			}
			// The server knows this key and refused it: asking again changes nothing. The watchdog stops the
			// transport with the reason (startupFailure); a test in the app has none, so the session ends here.
			refused, reason := C.aivpn_handshake_was_rejected() != 0, int(C.aivpn_get_handshake_reject_reason())
			if C.aivpn_cert_was_rejected() != 0 {
				refused, reason = true, aivpnCertificateRefused
			}
			if refused {
				log(fmt.Sprintf("%s%d", aivpnRefusal, reason))
				c.cancel()
				return
			}
			// Switched off on the server for now: it asks for the pause itself.
			if pause := int(C.aivpn_access_retry_seconds()); pause > 0 {
				log(fmt.Sprintf("AIVPN: the server has suspended this key, next try in %d s", pause))
				select {
				case <-run.Done():
					return
				case <-time.After(time.Duration(pause) * time.Second):
				}
				attempt = -1
				continue
			}
			// 0 is a rekey: the next session starts at once, unless sessions keep ending right away.
			if code == 0 && time.Since(began) >= 5*time.Second {
				attempt = -1
			} else {
				if code == 0 {
					log("AIVPN session ended at once, reconnecting")
				} else {
					log(fmt.Sprintf("AIVPN session ended (%d), reconnecting", int(code)))
				}
				select {
				case <-run.Done():
					return
				case <-time.After(time.Duration(min(attempt+1, 10)) * time.Second):
				}
			}
		}
	}()

	go c.serve(run, key, ready, local, spec, log)
	return nil
}

// serve starts the userspace stack once the session is up (the VPN address comes from the key or the
// server), pumps packets between it and the socket pair, and answers the SOCKS5 bridge.
func (c *aivpnCarrier) serve(run context.Context, key aivpnKey, ready chan struct{}, local *os.File, spec CarrierSpec, log func(string)) {
	// The watchdog starts it over (transportHealth.exited): nothing would answer the bridge otherwise. The session
	// ends here and not at that restart: a test in the app has no watchdog.
	stopped := func(reason string) {
		log("transport stopped: AIVPN: " + reason)
		c.cancel()
		C.aivpn_stop_tunnel()
	}
	select {
	case <-run.Done():
		return
	case <-ready:
	case <-time.After(60 * time.Second):
		stopped("no handshake in 60 s")
		return
	}
	address, err := netip.ParseAddr(key.VPNIP)
	if raw := uint32(C.aivpn_get_assigned_vpn_ip()); raw != 0 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], raw)
		address, err = netip.AddrFrom4(b), nil
	}
	if err != nil || !address.Is4() {
		stopped("the server gave no VPN address")
		return
	}
	var dns []netip.Addr
	if list, ok := spec.Config["dns"].([]any); ok {
		for _, d := range list {
			if a, err := netip.ParseAddr(str(d)); err == nil {
				dns = append(dns, a)
			}
		}
	}
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	device, network, err := netstack.CreateNetTUN([]netip.Addr{address}, dns, 1380)
	if err != nil {
		stopped(err.Error())
		return
	}
	c.deviceMu.Lock()
	if run.Err() != nil {
		c.deviceMu.Unlock()
		_ = device.Close()
		return
	}
	c.device = device
	c.deviceMu.Unlock()
	go func() {
		// Each new session calls ready again. The stack keeps the address it was made with: another one from
		// the server means its replies no longer reach it, so the transport starts over.
		for {
			select {
			case <-run.Done():
				return
			case <-ready:
			}
			if raw := uint32(C.aivpn_get_assigned_vpn_ip()); raw != 0 {
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], raw)
				if netip.AddrFrom4(b) != address {
					stopped("the server gave a new VPN address")
					return
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, 1600)
		for run.Err() == nil {
			n, err := local.Read(buf)
			if err != nil {
				return
			}
			_, _ = device.Write([][]byte{buf[:n]}, 0)
		}
	}()
	go func() {
		bufs, sizes := [][]byte{make([]byte, 1600)}, []int{0}
		for run.Err() == nil {
			n, err := device.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				_, _ = local.Write(bufs[i][:sizes[i]])
			}
		}
	}()
	serveSOCKS(run, c.listener, spec.User, spec.Pass, network.DialContext)
}

func (c *aivpnCarrier) Send(string) error { return nil }

func (c *aivpnCarrier) Close() error {
	if c.cancel != nil {
		c.cancel()
		C.aivpn_stop_tunnel()
	}
	if c.listener != nil {
		_ = c.listener.Close()
	}
	c.deviceMu.Lock()
	device := c.device
	c.device = nil
	c.deviceMu.Unlock()
	if device != nil {
		_ = device.Close()
	}
	release := func() {
		c.released.Do(func() {
			for _, f := range c.files {
				_ = f.Close()
			}
			if c.locked {
				c.locked = false
				aivpnRunning.Unlock()
			}
		})
	}
	if c.done != nil {
		select {
		case <-c.done:
		case <-time.After(5 * time.Second):
			// The Rust session still holds its end of the socket pair: its descriptor must not be closed
			// (and reused) under it, nor another AIVPN start before it returns.
			go func() {
				<-c.done
				release()
			}()
			return errors.New("AIVPN did not stop in 5 s")
		}
	}
	release()
	return nil
}
