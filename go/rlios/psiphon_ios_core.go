//go:build rlios_core && ios

package rlios

import (
	"context"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"RawlineCore/internal/psiphon"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/ClientLibrary/clientlib"
)

func init() {
	psiphon.RegisterIOSBridge(&inProcessPsiphonBridge{})
}

// inProcessPsiphonBridge runs psiphon-tunnel-core in-process for the brief WARP MASQUE region
// handshake (iOS forbids spawning child binaries in a Network Extension), then stops it and
// returns heap memory to the OS immediately so the extension stays within its 50 MB budget.
type inProcessPsiphonBridge struct {
	mu     sync.Mutex
	tunnel *clientlib.PsiphonTunnel
	cancel context.CancelFunc
}

func (b *inProcessPsiphonBridge) Start(configJSON string, timeoutSeconds int) (int, error) {
	b.Stop()
	if timeoutSeconds <= 0 {
		timeoutSeconds = 45
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSeconds)*time.Second)
	b.mu.Lock()
	b.cancel = cancel
	b.mu.Unlock()

	networkID := "RAWLINE"
	disableHTTP := true
	params := clientlib.Parameters{
		NetworkID:                     &networkID,
		EstablishTunnelTimeoutSeconds: &timeoutSeconds,
		DisableLocalHTTPProxy:         &disableHTTP,
	}
	tunnel, err := clientlib.StartTunnel(ctx, []byte(configJSON), "", params, nil, nil)
	if err != nil {
		cancel()
		b.mu.Lock()
		b.cancel = nil
		b.mu.Unlock()
		runtime.GC()
		debug.FreeOSMemory()
		return 0, err
	}

	b.mu.Lock()
	b.tunnel = tunnel
	b.mu.Unlock()
	return tunnel.SOCKSProxyPort, nil
}

func (b *inProcessPsiphonBridge) Stop() {
	b.mu.Lock()
	tunnel := b.tunnel
	cancel := b.cancel
	b.tunnel = nil
	b.cancel = nil
	b.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if tunnel != nil {
		tunnel.Stop()
		runtime.GC()
		debug.FreeOSMemory()
	}
}
