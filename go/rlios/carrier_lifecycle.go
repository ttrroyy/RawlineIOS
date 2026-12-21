package rlios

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
