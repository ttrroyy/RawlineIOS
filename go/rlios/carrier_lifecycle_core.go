//go:build rlios_core && darwin

package rlios

// carrierEvent sends event to every running native transport that listens for it, through each one's own
// ordered queue (lineQueue): the caller never waits on a transport. The caller must not hold t.access.
func (t *Tunnel) carrierEvent(event string) {
	t.access.Lock()
	type target struct {
		kind   string
		events *lineQueue
	}
	targets := make([]target, 0, len(t.carriers))
	for _, r := range t.carriers {
		targets = append(targets, target{r.spec.Kind, r.events})
	}
	t.access.Unlock()
	for _, x := range targets {
		x.events.push(carrierLifecycleLine(x.kind, event))
	}
}
