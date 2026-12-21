//go:build rlios_core && darwin

package rlios

// carrierEvent sends event to every running native transport that listens for it. The control line goes
// through a pipe its client reads between other work, so each is written on its own goroutine: the
// provider's sleep/wake and the path monitor never wait on a transport. A transport that is not reading
// holds at most a few lines; more are dropped (the next event says the same or newer).
func (t *Tunnel) carrierEvent(event string) {
	t.access.Lock()
	running := append([]*runningCarrier(nil), t.carriers...)
	t.access.Unlock()
	for _, r := range running {
		line := carrierLifecycleLine(r.spec.Kind, event)
		if line == "" || r.carrier == nil {
			continue
		}
		if r.pendingLines.Add(1) > 4 {
			r.pendingLines.Add(-1)
			continue
		}
		c := r.carrier
		go func(r *runningCarrier) {
			defer r.pendingLines.Add(-1)
			_ = c.Send(line)
		}(r)
	}
}
