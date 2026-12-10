package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/proto"
)

// writeGeoDat writes a geosite (or, with ip, geoip) file with the given codes into dir.
func writeGeoDat(t *testing.T, dir, name string, ip bool, codes ...string) {
	t.Helper()
	var msg proto.Message
	if ip {
		list := &geodata.GeoIPList{}
		for _, c := range codes {
			list.Entry = append(list.Entry, &geodata.GeoIP{Code: c, Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}})
		}
		msg = list
	} else {
		list := &geodata.GeoSiteList{}
		for _, c := range codes {
			list.Entry = append(list.Entry, &geodata.GeoSite{Code: c, Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: strings.ToLower(c) + ".example"}}})
		}
		msg = list
	}
	data, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// setupGeo writes the test geo set (geosite RU, CATEGORY-ADS-ALL; geoip RU, PRIVATE) into a new
// assets directory.
func setupGeo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeGeoDat(t, dir, "geosite.dat", false, "RU", "CATEGORY-ADS-ALL")
	writeGeoDat(t, dir, "geoip.dat", true, "RU", "PRIVATE")
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	return dir
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func field(rule any, key string) any { return rule.(map[string]any)[key] }

func TestGeoFilterRules(t *testing.T) {
	setupGeo(t)
	cfg := map[string]any{"routing": map[string]any{"rules": []any{
		map[string]any{"tag": "r0", "domain": []any{"geosite:ru", "geosite:missing"}, "outboundTag": "direct"},
		map[string]any{"tag": "r1", "domain": []any{"geosite:missing"}, "outboundTag": "direct"},
		map[string]any{"tag": "r2", "domain": []any{"geosite:missing"}, "port": "443", "outboundTag": "block"},
		// Xray ANDs domain and ip: without the domain condition the rule would catch all of
		// geoip:ru, so it goes as a whole.
		map[string]any{"tag": "r3", "domain": []any{"geosite:missing"}, "ip": []any{"geoip:ru"}, "outboundTag": "direct"},
		map[string]any{"tag": "r4", "network": "udp", "port": "6881-6889", "outboundTag": "block"},
		map[string]any{"tag": "r5", "ip": []any{"geoip:RU", "geoip:!missing2", "!geoip:Missing2"}, "outboundTag": "direct"},
		map[string]any{"tag": "r6", "domain": []any{"geosite:RU@cn", "ext:geosite.dat:missing3", "geosite:Category-Ads-All", "ext-domain:geosite.dat:ru"}, "outboundTag": "block"},
		map[string]any{"tag": "r7", "ip": "geoip:private,geoip:nope", "outboundTag": "direct"},
		map[string]any{"tag": "r8", "domain": []any{"domain:example.com", "geosite:missing"}, "ip": []any{"geoip:private"}, "outboundTag": "direct"},
	}}}
	report, err := filterGeoConfig(cfg, geoFileCodes)
	if err != nil {
		t.Fatal(err)
	}
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	var tags []string
	for _, r := range rules {
		tags = append(tags, field(r, "tag").(string))
	}
	if want := []string{"r0", "r4", "r5", "r6", "r7", "r8"}; !reflect.DeepEqual(tags, want) {
		t.Fatalf("rules left: %v, want %v", tags, want)
	}
	checks := []struct {
		rule        int
		key         string
		want        any
		wantMissing bool
	}{
		{0, "domain", []any{"geosite:ru"}, false},
		{1, "port", "6881-6889", false},
		{2, "ip", []any{"geoip:RU"}, false},
		{3, "domain", []any{"geosite:RU@cn", "geosite:Category-Ads-All", "ext-domain:geosite.dat:ru"}, false},
		{4, "ip", []any{"geoip:private"}, false},
		{5, "domain", []any{"domain:example.com"}, false},
		{5, "ip", []any{"geoip:private"}, false},
	}
	for _, c := range checks {
		if got := field(rules[c.rule], c.key); !reflect.DeepEqual(got, c.want) {
			t.Errorf("rule %s %s = %v, want %v", tags[c.rule], c.key, got, c.want)
		}
	}
	if !reflect.DeepEqual(rules[1], map[string]any{"tag": "r4", "network": "udp", "port": "6881-6889", "outboundTag": "block"}) {
		t.Errorf("rule without domain/ip changed: %v", rules[1])
	}

	if got, want := report.appLine(), "geo: missing ext:geosite.dat:missing3,geoip:missing2,geoip:nope,geosite:missing"; got != want {
		t.Errorf("app line = %q\nwant       %q", got, want)
	}
	wantWarn := []string{
		"geo: geoip.dat has no missing2, nope: dropped from 2 rules",
		"geo: geosite.dat has no missing, missing3: dropped from 6 rules (3 rules removed)",
	}
	if got := report.warnings(); !reflect.DeepEqual(got, wantWarn) {
		t.Errorf("warnings = %q\nwant %q", got, wantWarn)
	}
}

func TestGeoFilterDNS(t *testing.T) {
	setupGeo(t)
	cfg := map[string]any{"dns": map[string]any{
		"servers": []any{
			"1.1.1.1",
			map[string]any{"address": "a", "domains": []any{"geosite:missing"}},
			map[string]any{"address": "b", "domains": []any{"geosite:ru", "geosite:missing"}},
			map[string]any{"address": "c", "expectIPs": []any{"geoip:missing"}},
			map[string]any{"address": "d", "expectedIPs": []any{"geoip:ru", "geoip:missing"}},
			map[string]any{"address": "e", "domains": []any{"geosite:ru"}, "unexpectedIPs": []any{"geoip:missing"}},
		},
		"hosts": map[string]any{"geosite:missing": "1.2.3.4", "geosite:ru": "5.6.7.8", "example.com": "1.1.1.1"},
	}}
	report, err := filterGeoConfig(cfg, geoFileCodes)
	if err != nil {
		t.Fatal(err)
	}
	dns := cfg["dns"].(map[string]any)
	want := []any{
		"1.1.1.1",
		map[string]any{"address": "b", "domains": []any{"geosite:ru"}},
		map[string]any{"address": "c"},
		map[string]any{"address": "d", "expectedIPs": []any{"geoip:ru"}},
		map[string]any{"address": "e", "domains": []any{"geosite:ru"}},
	}
	if !reflect.DeepEqual(dns["servers"], want) {
		t.Errorf("servers = %s\nwant %s", mustJSON(t, dns["servers"]), mustJSON(t, want))
	}
	if want := map[string]any{"geosite:ru": "5.6.7.8", "example.com": "1.1.1.1"}; !reflect.DeepEqual(dns["hosts"], want) {
		t.Errorf("hosts = %v, want %v", dns["hosts"], want)
	}
	wantWarn := []string{
		"geo: geoip.dat has no missing: dropped from 3 DNS servers (expectIPs removed from 1 DNS server, which now accept any answer)",
		"geo: geosite.dat has no missing: dropped from 2 DNS servers (1 DNS server removed), 1 dns.hosts entry removed",
	}
	if got := report.warnings(); !reflect.DeepEqual(got, wantWarn) {
		t.Errorf("warnings = %q\nwant %q", got, wantWarn)
	}
}

func TestGeoFilterAppLine(t *testing.T) {
	setupGeo(t)
	build := func(a, b, c string) map[string]any {
		return map[string]any{
			"routing": map[string]any{"rules": []any{
				map[string]any{"domain": []any{a, "geosite:ru"}, "outboundTag": "direct"},
				map[string]any{"ip": []any{b}, "outboundTag": "block"},
				map[string]any{"domain": []any{a}, "outboundTag": "block"}, // a again: no repeat
			}},
			"dns": map[string]any{"servers": []any{map[string]any{"address": "1.1.1.1", "domains": []any{c, "geosite:category-ads-all"}}}},
		}
	}
	report, err := filterGeoConfig(build("geosite:Zeta", "geoip:beta", "geosite:alpha@ads"), geoFileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := report.appLine(), "geo: missing geoip:beta,geosite:alpha,geosite:zeta"; got != want {
		t.Errorf("app line = %q, want %q", got, want)
	}
	if strings.Count(report.appLine(), "\n") != 0 {
		t.Error("app line spans several lines")
	}

	report, err = filterGeoConfig(build("geosite:ru", "geoip:private", "geosite:category-ads-all"), geoFileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if line := report.appLine(); line != "" || len(report.warnings()) != 0 {
		t.Errorf("full set: app line %q, warnings %q; want none", line, report.warnings())
	}
}

func TestGeoFilterUnchanged(t *testing.T) {
	setupGeo(t)
	cfg := map[string]any{
		"routing": map[string]any{"rules": []any{
			map[string]any{"domain": "geosite:ru,geosite:RU@cn", "outboundTag": "direct"},
			map[string]any{"ip": []any{"geoip:!ru", "!geoip:private", "10.0.0.0/8"}, "outboundTag": "block"},
		}},
		"dns": map[string]any{
			"servers": []any{"1.1.1.1", map[string]any{"address": "8.8.8.8", "domains": []any{"geosite:category-ads-all"}, "expectIPs": []any{"geoip:ru"}}},
			"hosts":   map[string]any{"geosite:ru": "1.2.3.4"},
		},
	}
	before := mustJSON(t, cfg)
	report, err := filterGeoConfig(cfg, geoFileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if after := mustJSON(t, cfg); after != before || !report.empty() {
		t.Errorf("config changed:\n%s\n%s", before, after)
	}
	raw := []byte(before)
	out, _, err := applyGeoFilter(raw, geoFileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if &out[0] != &raw[0] {
		t.Error("applyGeoFilter re-serialized a config with nothing dropped")
	}
}

func TestGeoFilterErrors(t *testing.T) {
	dir := setupGeo(t)
	cfg := map[string]any{"routing": map[string]any{"rules": []any{
		map[string]any{"domain": []any{"ext:../x.dat:tag"}, "outboundTag": "direct"},
	}}}
	if _, err := filterGeoConfig(cfg, geoFileCodes); err == nil || !strings.Contains(err.Error(), "bare file name") {
		t.Errorf("error = %v, want the path refused", err)
	}

	// A broken file is an error, and nothing is dropped.
	if err := os.WriteFile(filepath.Join(dir, "broken.dat"), []byte{0x0a, 0xff, 0xff, 0x03, 0x0a}, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg = map[string]any{"routing": map[string]any{"rules": []any{
		map[string]any{"domain": []any{"geosite:missing", "ext:broken.dat:x"}, "outboundTag": "direct"},
	}}}
	before := mustJSON(t, cfg)
	if _, err := filterGeoConfig(cfg, geoFileCodes); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Errorf("error = %v, want a corrupt file error", err)
	}
	if mustJSON(t, cfg) != before {
		t.Error("entries dropped despite the error")
	}
}

func TestReadGeoCodesLarge(t *testing.T) {
	list := &geodata.GeoSiteList{}
	for i := range 5000 {
		site := &geodata.GeoSite{Code: fmt.Sprintf("CAT-%04d", i)}
		for j := range 30 {
			site.Domain = append(site.Domain, &geodata.Domain{Type: geodata.Domain_Full, Value: fmt.Sprintf("host%d.cat%d.example.com", j, i)})
		}
		list.Entry = append(list.Entry, site)
	}
	data, err := proto.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := readGeoCodes(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 5000 || !codes["CAT-0000"] || !codes["CAT-4999"] || codes["CAT-5000"] {
		t.Errorf("got %d codes", len(codes))
	}
	if _, err := readGeoCodes(bytes.NewReader(data[:len(data)-7])); err == nil {
		t.Error("truncated file read without an error")
	}

	// Read once per process: a file rewritten later still gives the codes read first.
	dir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	writeGeoDat(t, dir, "once.dat", false, "A")
	if c, err := geoFileCodes("once.dat"); err != nil || !c["A"] {
		t.Fatalf("codes = %v, %v", c, err)
	}
	writeGeoDat(t, dir, "once.dat", false, "B")
	if c, _ := geoFileCodes("once.dat"); !c["A"] || c["B"] {
		t.Errorf("file read again: %v", c)
	}
}

// loadAndSwitchDPI loads jsonConfig into Xray (core.New, no Start) and switches its DPI rules
// off and on again, returning the router configs.
func loadAndSwitchDPI(t *testing.T, jsonConfig []byte) (on, off *router.Config) {
	t.Helper()
	config, err := serial.LoadJSONConfig(bytes.NewReader(jsonConfig))
	if err != nil {
		t.Fatalf("LoadJSONConfig: %v", err)
	}
	server, err := core.New(config)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	onMsg, offMsg, err := dpiRouterConfigs(config)
	if err != nil {
		t.Fatal(err)
	}
	r := server.GetFeature(routing.RouterType()).(routing.Router)
	if err := r.AddRule(offMsg, false); err != nil {
		t.Errorf("DPI rules off: %v", err)
	}
	if err := r.AddRule(onMsg, false); err != nil {
		t.Errorf("DPI rules on: %v", err)
	}
	onInst, _ := onMsg.GetInstance()
	offInst, _ := offMsg.GetInstance()
	return onInst.(*router.Config), offInst.(*router.Config)
}

func TestGeoFilterRouteFlags(t *testing.T) {
	setupGeo(t)
	cfg, err := parseProxyLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?security=tls&type=tcp&encryption=none&sni=example.com")
	if err != nil {
		t.Fatal(err)
	}
	build := func(routeDirect, routeDPI string) []byte {
		t.Helper()
		raw, err := buildXrayConfig([]*ProxyConfig{cfg}, "", "", "", "127.0.0.1:1080", "", []string{"8.8.8.8"}, "", false, 30, 0, "", "",
			routeSpec{direct: routeDirect, dpiSocks: "127.0.0.1:1082", dpi: routeDPI}, "http://x/", false, false, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		out, report, err := applyGeoFilter(raw, geoFileCodes)
		if err != nil {
			t.Fatal(err)
		}
		if report.empty() {
			t.Fatal("nothing dropped")
		}
		return out
	}
	rulesByOut := func(raw []byte) map[string][]map[string]any {
		var c map[string]any
		json.Unmarshal(raw, &c)
		out := map[string][]map[string]any{}
		for _, r := range c["routing"].(map[string]any)["rules"].([]any) {
			m := r.(map[string]any)
			tag, _ := m["outboundTag"].(string)
			out[tag] = append(out[tag], m)
		}
		return out
	}

	// -route-direct "geosite:missing,ya.ru" keeps ya.ru; -route-dpi keeps its present entry.
	raw := build("geosite:missing,ya.ru", "geosite:missing,domain:youtube.com")
	rules := rulesByOut(raw)
	if d := rules["bypass-out"]; len(d) != 1 || !reflect.DeepEqual(d[0]["domain"], []any{"ya.ru"}) {
		t.Errorf("bypass rules = %v, want domain [ya.ru]", d)
	}
	if d := rules[dpiOutboundTag]; len(d) != 1 || d[0]["ruleTag"] != dpiRuleTag || !reflect.DeepEqual(d[0]["domain"], []any{"domain:youtube.com"}) {
		t.Errorf("dpi rules = %v", d)
	}
	on, off := loadAndSwitchDPI(t, raw)
	if len(on.Rule)-len(off.Rule) != 2 { // the QUIC block and the dpi-out rule
		t.Errorf("DPI switch: %d rules on, %d off", len(on.Rule), len(off.Rule))
	}

	// -route-dpi with only a missing category: no DPI rules left, the switch still works.
	raw = build("", "geosite:missing")
	for _, r := range rulesByOut(raw)["block-out"] {
		if isDPIRuleTag(r["ruleTag"].(string)) {
			t.Errorf("DPI QUIC rule left: %v", r)
		}
	}
	if len(rulesByOut(raw)[dpiOutboundTag]) != 0 {
		t.Error("DPI rule left")
	}
	on, off = loadAndSwitchDPI(t, raw)
	if len(on.Rule) != len(off.Rule) {
		t.Errorf("DPI switch: %d rules on, %d off", len(on.Rule), len(off.Rule))
	}
}

func TestGeoFilterXrayJSONLoads(t *testing.T) {
	setupGeo(t)
	c := remnawaveConfig()
	rules := c["routing"].(map[string]any)["rules"].([]any)
	rules[2].(map[string]any)["domain"] = []any{"geosite:category-gov-ru"}
	rules[3].(map[string]any)["ip"] = []any{"geoip:private", "geoip:foo"}
	// remnawaveConfig's dns already asks for geosite:google, which this set lacks.
	opts := baseXrayJSONOptions()
	opts.dpiSocks = "127.0.0.1:1082"
	opts.routeDPI = "geosite:youtube,domain:youtube.com"
	raw, _ := json.Marshal(c)
	res, err := prepareXrayJSONConfig(raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	out, report, err := applyGeoFilter(res.config, geoFileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := report.appLine(), "geo: missing geoip:foo,geosite:category-gov-ru,geosite:google,geosite:youtube"; got != want {
		t.Errorf("app line = %q, want %q", got, want)
	}
	on, off := loadAndSwitchDPI(t, out)
	if len(off.BalancingRule) != 1 || len(on.Rule)-len(off.Rule) != 2 {
		t.Errorf("DPI switch: %d rules on, %d off, %d balancers", len(on.Rule), len(off.Rule), len(off.BalancingRule))
	}
}
