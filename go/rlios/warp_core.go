//go:build rlios_core && darwin

package rlios

import (
	"encoding/json"
	"errors"

	"RawlineCore/mobile"
)

// RegisterWarpIdentity registers a new Cloudflare WARP device ("wireguard" or "masque") through RawlineCore and returns
// it as JSON for WarpProfileJSON: one registration serves every attempt to connect with it. optionsJSON is a
// WarpRegistration. Blocks for 10 s and 10 s more for each host: call it off the main thread.
func RegisterWarpIdentity(tunnel, optionsJSON string) (string, error) {
	var options WarpRegistration
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &options); err != nil {
			return "", err
		}
	}
	request := &mobile.WarpRegisterRequest{TunnelType: tunnel, TLSFragment: options.Fragment, TLSRecordFragment: options.RecordFragment}
	if options.Fragment {
		request.TLSFragmentFallbackDelay = options.FallbackDelay
	}
	for _, host := range options.hosts() {
		request.AddAPIHost(host)
	}
	identity, err := mobile.WarpRegister(request)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(WarpIdentity{
		IPv4: identity.IPv4, IPv6: identity.IPv6, PrivateKey: identity.PrivateKey,
		PeerPublicKey: identity.PeerPublicKey, Endpoint: identity.Endpoint, Reserved: identity.Reserved,
	})
	return string(b), err
}

// WarpProfileJSON is a registered device as a profile: "wireguard", "amnezia" (the WireGuard device behind AmneziaWG's
// junk packets) or "masque".
func WarpProfileJSON(mode, identityJSON string) (string, error) {
	var id WarpIdentity
	if err := json.Unmarshal([]byte(identityJSON), &id); err != nil {
		return "", errors.New("WARP identity: " + err.Error())
	}
	if mode == "amnezia" {
		packets, err := mobile.GenQuicSignature("www.cloudflare.com")
		if err != nil {
			return "", err
		}
		for packets.HasNext() {
			id.AmneziaPackets = append(id.AmneziaPackets, packets.Next())
		}
	}
	p, err := WarpProfile(mode, id)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(p)
	return string(b), err
}
