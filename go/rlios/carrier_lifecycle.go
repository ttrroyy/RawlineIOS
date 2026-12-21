package rlios

import "sync"

// The device and network events RawlineMobile writes to a native transport's stdin (WdttPlusLifecycle,
// CarrierProcess): WDTT Plus and FreeTurn take them as they are — DEVICE_SLEEP / DEVICE_WAKE for the screen,
// CONNECTION_NETWORK on a handover, CONNECTION_ONLINE / CONNECTION_OFFLINE for the network's state — and
// qWDTT only hears the screen, as SCREEN_OFF / SCREEN_ON. The other transports get none.
const (
	eventSleep   = "DEVICE_SLEEP"
	eventWake    = "DEVICE_WAKE"
	eventNetwork = "CONNECTION_NETWORK"
	eventOnline  = "CONNECTION_ONLINE"
	eventOffline = "CONNECTION_OFFLINE"
)

// carrierLifecycleLine is the line a transport of kind is sent for event, "" when it is sent none.
func carrierLifecycleLine(kind, event string) string {
	switch kind {
	case "wdttplus", "freeturn":
		return event
	case "qwdtt":
		switch event {
		case eventSleep:
			return "SCREEN_OFF"
		case eventWake:
			return "SCREEN_ON"
		}
	}
	return ""
}

// eventPair is the event an event replaces while both still wait: only the newer state matters.
func eventPair(line string) string {
	switch line {
	case "DEVICE_SLEEP", "DEVICE_WAKE":
		return "device"
	case "SCREEN_OFF", "SCREEN_ON":
		return "screen"
	case "CONNECTION_ONLINE", "CONNECTION_OFFLINE":
		return "online"
	}
	return line
}

// lineQueue writes one transport's lifecycle lines in order, one at a time, on a goroutine of its own: the
// provider's sleep/wake and the path monitor never wait on a transport that is busy. A line replaces a
// waiting one of its pair (OFFLINE after ONLINE, WAKE after SLEEP), so a slow reader gets the latest state
// and nothing out of order; past a few lines the oldest go.
type lineQueue struct {
	mu      sync.Mutex
	send    func(string) error
	pending []string
	busy    bool
}

func newLineQueue(send func(string) error) *lineQueue { return &lineQueue{send: send} }

func (q *lineQueue) push(line string) {
	if q == nil || line == "" {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	pair := eventPair(line)
	kept := q.pending[:0]
	for _, waiting := range q.pending {
		if eventPair(waiting) != pair {
			kept = append(kept, waiting)
		}
	}
	q.pending = append(kept, line)
	if len(q.pending) > 8 {
		q.pending = q.pending[len(q.pending)-8:]
	}
	if !q.busy {
		q.busy = true
		go q.drain()
	}
}

func (q *lineQueue) drain() {
	for {
		q.mu.Lock()
		if len(q.pending) == 0 {
			q.busy = false
			q.mu.Unlock()
			return
		}
		line := q.pending[0]
		q.pending = q.pending[1:]
		q.mu.Unlock()
		_ = q.send(line)
	}
}
