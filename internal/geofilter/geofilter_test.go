package geofilter

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"

	"vless-client/internal/testutil"
)

func field(rule any, key string) any { return rule.(map[string]any)[key] }

func TestGeoFilterRules(t *testing.T) {
	testutil.SetupGeo(t)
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
	report, err := Filter(cfg, FileCodes)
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

	if got, want := report.AppLine(), "geo: missing ext:geosite.dat:missing3,geoip:missing2,geoip:nope,geosite:missing"; got != want {
		t.Errorf("app line = %q\nwant       %q", got, want)
	}
	wantWarn := []string{
		"geo: geoip.dat has no missing2, nope: dropped from 2 rules",
		"geo: geosite.dat has no missing, missing3: dropped from 6 rules (3 rules removed)",
	}
	if got := report.Warnings(); !reflect.DeepEqual(got, wantWarn) {
		t.Errorf("warnings = %q\nwant %q", got, wantWarn)
	}
}

func TestGeoFilterDNS(t *testing.T) {
	testutil.SetupGeo(t)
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
	report, err := Filter(cfg, FileCodes)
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
		t.Errorf("servers = %s\nwant %s", testutil.MustJSON(t, dns["servers"]), testutil.MustJSON(t, want))
	}
	if want := map[string]any{"geosite:ru": "5.6.7.8", "example.com": "1.1.1.1"}; !reflect.DeepEqual(dns["hosts"], want) {
		t.Errorf("hosts = %v, want %v", dns["hosts"], want)
	}
	wantWarn := []string{
		"geo: geoip.dat has no missing: dropped from 3 DNS servers (expectIPs removed from 1 DNS server, which now accept any answer)",
		"geo: geosite.dat has no missing: dropped from 2 DNS servers (1 DNS server removed), 1 dns.hosts entry removed",
	}
	if got := report.Warnings(); !reflect.DeepEqual(got, wantWarn) {
		t.Errorf("warnings = %q\nwant %q", got, wantWarn)
	}
}

func TestGeoFilterAppLine(t *testing.T) {
	testutil.SetupGeo(t)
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
	report, err := Filter(build("geosite:Zeta", "geoip:beta", "geosite:alpha@ads"), FileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := report.AppLine(), "geo: missing geoip:beta,geosite:alpha,geosite:zeta"; got != want {
		t.Errorf("app line = %q, want %q", got, want)
	}
	if strings.Count(report.AppLine(), "\n") != 0 {
		t.Error("app line spans several lines")
	}

	report, err = Filter(build("geosite:ru", "geoip:private", "geosite:category-ads-all"), FileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if line := report.AppLine(); line != "" || len(report.Warnings()) != 0 {
		t.Errorf("full set: app line %q, warnings %q; want none", line, report.Warnings())
	}
}

func TestGeoFilterUnchanged(t *testing.T) {
	testutil.SetupGeo(t)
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
	before := testutil.MustJSON(t, cfg)
	report, err := Filter(cfg, FileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if after := testutil.MustJSON(t, cfg); after != before || !report.Empty() {
		t.Errorf("config changed:\n%s\n%s", before, after)
	}
	raw := []byte(before)
	out, _, err := Apply(raw, FileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if &out[0] != &raw[0] {
		t.Error("applyGeoFilter re-serialized a config with nothing dropped")
	}
}

func TestGeoFilterErrors(t *testing.T) {
	dir := testutil.SetupGeo(t)
	cfg := map[string]any{"routing": map[string]any{"rules": []any{
		map[string]any{"domain": []any{"ext:../x.dat:tag"}, "outboundTag": "direct"},
	}}}
	if _, err := Filter(cfg, FileCodes); err == nil || !strings.Contains(err.Error(), "bare file name") {
		t.Errorf("error = %v, want the path refused", err)
	}

	// A broken file is an error, and nothing is dropped.
	if err := os.WriteFile(filepath.Join(dir, "broken.dat"), []byte{0x0a, 0xff, 0xff, 0x03, 0x0a}, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg = map[string]any{"routing": map[string]any{"rules": []any{
		map[string]any{"domain": []any{"geosite:missing", "ext:broken.dat:x"}, "outboundTag": "direct"},
	}}}
	before := testutil.MustJSON(t, cfg)
	if _, err := Filter(cfg, FileCodes); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Errorf("error = %v, want a corrupt file error", err)
	}
	if testutil.MustJSON(t, cfg) != before {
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
	testutil.WriteGeoDat(t, dir, "once.dat", false, "A")
	if c, err := FileCodes("once.dat"); err != nil || !c["A"] {
		t.Fatalf("codes = %v, %v", c, err)
	}
	testutil.WriteGeoDat(t, dir, "once.dat", false, "B")
	if c, _ := FileCodes("once.dat"); !c["A"] || c["B"] {
		t.Errorf("file read again: %v", c)
	}
}

func TestGeoFilterMissingFiles(t *testing.T) {
	t.Setenv("XRAY_LOCATION_ASSET", t.TempDir())
	cfg := testutil.RemnawaveConfig()
	before := testutil.ToJSONValue(t, cfg)
	_, err := Filter(cfg, FileCodes)
	if err == nil || !strings.Contains(err.Error(), "geo files are missing: geoip.dat, geosite.dat") {
		t.Errorf("error = %v", err)
	}
	if !reflect.DeepEqual(testutil.ToJSONValue(t, cfg), before) {
		t.Error("entries dropped although the files are missing")
	}
}
