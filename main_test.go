package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"

	"vless-client/internal/xrayconf"
)

func TestValidateTestFlagsRounds(t *testing.T) {
	const u = "http://connectivitycheck.gstatic.com/generate_204"
	for _, r := range []int{0, 6, -1} {
		if err := validateTestFlags(u, 5, 8, r); err == nil || !strings.Contains(err.Error(), "-test-rounds") {
			t.Errorf("rounds %d: error = %v", r, err)
		}
	}
	for _, r := range []int{1, 2, 5} {
		if err := validateTestFlags(u, 5, 8, r); err != nil {
			t.Errorf("rounds %d: %v", r, err)
		}
	}
}

func TestLoadRoutingFlag(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "routing.json")
	os.WriteFile(good, []byte(`{"rules": [
		{"action": "block", "network": "udp", "port": "443"},
		{"action": "direct", "protocol": ["bittorrent"]},
		{"action": "direct", "domain": ["geosite:category-ru"], "ip": ["geoip:ru"]},
		{"action": "dpi"}
	]}`), 0o644)
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"rules": [{"name": "X", "action": "block"}]}`), 0o644)

	if c, notes, err := loadRoutingFlag("", false, "geosite:ru", "", ""); c != nil || notes != nil || err != nil {
		t.Errorf("without -routing: %v %v %v", c, notes, err)
	}
	c, notes, err := loadRoutingFlag(good, false, "", "", "")
	if err != nil || c == nil || len(c.Rules) != 4 {
		t.Fatalf("good file: %v %v", c, err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "4 rules") {
		t.Errorf("notes %v", notes)
	}
	for _, flags := range [][3]string{{"geosite:ru", "", ""}, {"", "x.com", ""}, {"", "", "domain:youtube.com"}} {
		_, _, err := loadRoutingFlag(good, false, flags[0], flags[1], flags[2])
		if err == nil || !strings.Contains(err.Error(), "-routing replaces -route-direct/-route-block/-route-dpi") {
			t.Errorf("%v: %v", flags, err)
		}
	}
	// The same with -xray-json.
	if _, _, err := loadRoutingFlag(good, true, "", "", "x"); err == nil {
		t.Error("-route-dpi with -routing and -xray-json: no error")
	}
	// -xray-json ignores it without reading the file.
	c, notes, err = loadRoutingFlag(filepath.Join(dir, "missing.json"), true, "", "", "")
	if err != nil || c != nil || len(notes) != 1 || !strings.Contains(notes[0], "-routing is ignored with -xray-json") {
		t.Errorf("-xray-json: %v %v %v", c, notes, err)
	}
	if _, _, err := loadRoutingFlag(bad, false, "", "", ""); err == nil || !strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), `rule 1 ("X")`) {
		t.Errorf("bad file: %v", err)
	}
	if _, _, err := loadRoutingFlag(filepath.Join(dir, "missing.json"), false, "", "", ""); err == nil {
		t.Error("missing file: no error")
	}

}

func TestXrayJSONIgnored(t *testing.T) {
	// -xray-json ignores these with a warning (its config brings its own DNS and transport).
	if got := xrayJSONIgnored([]namedFlag{{"-fragment", false}, {"-noise", true}, {"-server-resolve-doh", true}}); !reflect.DeepEqual(got, []string{"-noise", "-server-resolve-doh"}) {
		t.Errorf("xray-json ignored = %v", got)
	}
}

func TestWireGuardFromFlags(t *testing.T) {
	const priv, pub, psk = "cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA=", "cHVibGlja2V5cHVibGlja2V5cHVibGlja2V5cHViMDA=", "cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrMDA="
	const endpoint = "wg.example.com:51820"

	// WireGuard mode needs all three of -wg-private-key, -wg-public-key and -wg-endpoint.
	for _, f := range [][3]string{{"", pub, endpoint}, {priv, "", endpoint}, {priv, pub, ""}} {
		if _, _, ok := wireGuardFromFlags(f[0], f[1], psk, f[2], "10.0.0.2/32", 1280, 25); ok {
			t.Errorf("%q: WireGuard mode without a required flag", f)
		}
	}

	iface, peer, ok := wireGuardFromFlags(priv, pub, psk, endpoint, "10.0.0.2/32, fd00::2/128", 1280, 25)
	if !ok {
		t.Fatal("all -wg-* flags set: not WireGuard mode")
	}
	b, err := xrayconf.BuildWireGuardXrayConfig(iface, peer, "127.0.0.1:1080", "", []string{"8.8.8.8"}, "", false, "", "", xrayconf.RouteSpec{}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(b)); err != nil {
		t.Fatalf("Xray rejects the config: %v", err)
	}
	var cfg struct {
		Outbounds []struct {
			Tag      string
			Protocol string
			Settings map[string]any
		}
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"secretKey": priv,
		"address":   []any{"10.0.0.2/32", "fd00::2/128"},
		"mtu":       1280.0,
		"peers": []any{map[string]any{
			"publicKey":    pub,
			"preSharedKey": psk,
			"endpoint":     endpoint,
			"keepAlive":    25.0,
		}},
	}
	if len(cfg.Outbounds) == 0 || cfg.Outbounds[0].Tag != "proxy" || cfg.Outbounds[0].Protocol != "wireguard" {
		t.Fatalf("first outbound: %+v", cfg.Outbounds)
	}
	if got := cfg.Outbounds[0].Settings; !reflect.DeepEqual(got, want) {
		t.Errorf("wireguard settings:\n got %v\nwant %v", got, want)
	}

	// Optional flags left out: no preSharedKey, keepAlive, mtu or address.
	iface, peer, _ = wireGuardFromFlags(priv, pub, "", endpoint, "", 0, 0)
	if iface.Address != nil || iface.MTU != 0 || peer.PresharedKey != "" || peer.KeepAlive != 0 {
		t.Errorf("optional flags: %+v %+v", iface, peer)
	}
}
