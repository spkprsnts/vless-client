package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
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

	// From YAML: "routing:" is read, and -route-* from the file conflicts the same way.
	yml := filepath.Join(dir, "config.yaml")
	os.WriteFile(yml, []byte("routing: "+good+"\nroute_direct: geosite:ru\n"), 0o644)
	fc, err := loadFileConfig(yml, true)
	if err != nil {
		t.Fatal(err)
	}
	var s [25]string
	var n [6]int
	var b [3]bool
	var xrayJSON, noise, doh, ip, routingPath string
	applyFileConfig(fc, map[string]bool{},
		&s[0], &s[1], &s[2], &s[3], &s[4], &s[5], &s[6], &s[7], &s[8], &s[9], &s[10], &s[11], &s[12], &s[13], &s[14], &s[15], &s[16], &s[17], &s[18], &s[19], &s[20], &s[21], &s[22], &s[23], &s[24],
		&n[0], &n[1], &n[2], &n[3], &n[4], &n[5], &b[0], &b[1], &b[2], &xrayJSON, &noise, &doh, &ip, &routingPath)
	if routingPath != good {
		t.Fatalf("routing from YAML = %q", routingPath)
	}
	routeDirect := s[18] // the 19th string flag: route-direct
	if routeDirect != "geosite:ru" {
		t.Fatalf("route_direct from YAML = %q", routeDirect)
	}
	if _, _, err := loadRoutingFlag(routingPath, false, routeDirect, "", ""); err == nil {
		t.Error("YAML routing + route_direct: no error")
	}
}

func TestServerResolveFileConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yamlText := "server_resolve_doh: https://dns.example.com/dns-query\n" +
		"server_resolve_ip: 1.1.1.1\n" +
		`noise: '[{"rand":"10-20"}]'` + "\n"
	if err := os.WriteFile(path, []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}
	fc, err := loadFileConfig(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if fc.ResolveDoH != "https://dns.example.com/dns-query" || fc.ResolveIP != "1.1.1.1" || fc.Noise != `[{"rand":"10-20"}]` {
		t.Fatalf("YAML keys not read: %+v", fc)
	}
	var s [25]string
	var n [6]int
	var b [3]bool
	var xrayJSON, noise, doh, ip, routing string
	ip = "9.9.9.9"
	applyFileConfig(fc, map[string]bool{"server-resolve-ip": true},
		&s[0], &s[1], &s[2], &s[3], &s[4], &s[5], &s[6], &s[7], &s[8], &s[9], &s[10], &s[11], &s[12], &s[13], &s[14], &s[15], &s[16], &s[17], &s[18], &s[19], &s[20], &s[21], &s[22], &s[23], &s[24],
		&n[0], &n[1], &n[2], &n[3], &n[4], &n[5], &b[0], &b[1], &b[2], &xrayJSON, &noise, &doh, &ip, &routing)
	if doh != fc.ResolveDoH || noise != fc.Noise {
		t.Errorf("file values not applied: doh %q, noise %q", doh, noise)
	}
	if ip != "9.9.9.9" {
		t.Errorf("-server-resolve-ip from the command line was overridden: %q", ip)
	}
}

func TestXrayJSONIgnored(t *testing.T) {
	// -xray-json ignores these with a warning (its config brings its own DNS and transport).
	if got := xrayJSONIgnored([]namedFlag{{"-fragment", false}, {"-noise", true}, {"-server-resolve-doh", true}}); !reflect.DeepEqual(got, []string{"-noise", "-server-resolve-doh"}) {
		t.Errorf("xray-json ignored = %v", got)
	}
}
