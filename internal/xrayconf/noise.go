package xrayconf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

// ParseNoise turns -noise, a JSON array of Xray finalmask noise items (the "noise" field of the
// "noise" UDP mask: {rand, randRange, type, packet, delay}), into that UDP mask, checked by
// building it the way Xray will. Empty means off (nil).
//
// One spelling Xray itself rejects is accepted: {"type":"rand","packet":"10-20"}, Freedom's old
// "noises" form, which apps still produce from providers' "noises-type: rand" settings. finalmask
// has no "rand" type, the random size range goes in "rand", so the item is rewritten to that.
func ParseNoise(v string) (map[string]any, error) {
	if strings.TrimSpace(v) == "" {
		return nil, nil
	}
	const want = `want a JSON array of Xray noise items, e.g. [{"rand":"10-20","delay":"10-16"}]`
	var items []any
	if err := json.Unmarshal([]byte(v), &items); err != nil {
		return nil, fmt.Errorf("invalid -noise: %s: %v", want, err)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("invalid -noise: empty array, %s", want)
	}
	for i, it := range items {
		item, ok := it.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid -noise: item %d is not an object, %s", i, want)
		}
		normalizeRandNoise(item)
	}

	settings := map[string]any{"noise": items}
	raw, err := json.Marshal(settings)
	if err != nil {
		return nil, fmt.Errorf("invalid -noise: %v", err)
	}
	// Unknown keys are refused: Xray would silently drop a misspelled one.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var mask conf.NoiseMask
	if err := dec.Decode(&mask); err != nil {
		return nil, fmt.Errorf("invalid -noise: %v", err)
	}
	if _, err := mask.Build(); err != nil {
		return nil, fmt.Errorf("invalid -noise: %v", err)
	}
	return map[string]any{"type": "noise", "settings": settings}, nil
}

// normalizeRandNoise rewrites an old-style {"type":"rand","packet":<range>} item to finalmask's
// {"rand":<range>} (see ParseNoise).
func normalizeRandNoise(item map[string]any) {
	t, _ := item["type"].(string)
	if !strings.EqualFold(t, "rand") {
		return
	}
	delete(item, "type")
	if packet, ok := item["packet"]; ok {
		if _, has := item["rand"]; !has {
			item["rand"] = packet
		}
		delete(item, "packet")
	}
}

// linkUsesUDP reports whether cfg's connection to the server runs over UDP, where the noise mask
// applies: Hysteria2 (QUIC), mKCP, and XHTTP over HTTP/3 (TLS with alpn=h3 exactly, see
// splithttp's decideHTTPVersion). Everything else is a TCP stream.
func linkUsesUDP(cfg *ProxyConfig) bool {
	if cfg.Protocol == "hysteria2" {
		return true
	}
	switch cfg.Params["type"] {
	case "kcp", "mkcp":
		return true
	case "xhttp", "splithttp":
		security := cfg.Params["security"]
		if security == "" {
			security = "tls"
		}
		return security == "tls" && cfg.Params["alpn"] == "h3"
	}
	return false
}

// dialingUDPMasks are the UDP masks that open the socket themselves (HandleDial in xray-core).
var dialingUDPMasks = []string{"udphop", "xicmp"}

// applyNoise adds cfg.Noise as a finalmask UDP mask on UDP transports (see linkUsesUDP). A link
// that brings its own noise mask via fm= keeps it as it is.
//
// Order: xray-core reverses the "udp" list (finalmask.NewFinalMask), so the last mask in the JSON
// sits right on the socket and the first one sees the packets first; a mask that dials itself
// (udphop, xicmp) has to be the last one. noise goes directly above it, or last if there's none.
// So its junk packets reach the wire as they are, not obfuscated or framed by salamander,
// mkcp-legacy or header-custom (which still wrap the real packets as before), and they go out
// before the first real packet to each destination address.
func applyNoise(streamSettings map[string]any, cfg *ProxyConfig) {
	if cfg.Noise == nil || !linkUsesUDP(cfg) {
		return
	}
	fm, _ := streamSettings["finalmask"].(map[string]any)
	if fm == nil {
		fm = map[string]any{}
		streamSettings["finalmask"] = fm
	}
	udp, _ := fm["udp"].([]any)
	if hasMask(udp, "noise") {
		return
	}
	fm["udp"] = insertNoiseMask(udp, cfg.Noise)
}

// insertNoiseMask returns udp with noise placed as applyNoise describes.
func insertNoiseMask(udp []any, noise map[string]any) []any {
	udp = slices.Clone(udp)
	for i, m := range udp {
		for _, t := range dialingUDPMasks {
			if hasMask([]any{m}, t) {
				return slices.Insert(udp, i, any(noise))
			}
		}
	}
	return append(udp, noise)
}
