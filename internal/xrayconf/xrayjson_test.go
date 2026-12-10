package xrayconf

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/proto"

	"vless-client/internal/geofilter"
	"vless-client/internal/testutil"
)

func baseXrayJSONOptions() XrayJSONOptions {
	return XrayJSONOptions{
		Listen: "127.0.0.1:1080",
		HTTP:   "127.0.0.1:1081",
		DNS:    []string{"8.8.8.8"},
	}
}

// prepare runs PrepareXrayJSONConfig on cfg and decodes the result back into a map.
func prepare(t *testing.T, cfg map[string]any, opts XrayJSONOptions) (map[string]any, *XrayJSONResult) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := PrepareXrayJSONConfig(raw, opts)
	if err != nil {
		t.Fatalf("prepareXrayJSONConfig: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(res.Config, &out); err != nil {
		t.Fatal(err)
	}
	return out, res
}

func prepareErr(t *testing.T, cfg map[string]any, opts XrayJSONOptions) error {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = PrepareXrayJSONConfig(raw, opts)
	if err == nil {
		t.Fatal("prepareXrayJSONConfig succeeded, want an error")
	}
	return err
}

func rulesOf(t *testing.T, cfg map[string]any) []map[string]any {
	t.Helper()
	var rules []map[string]any
	for _, r := range cfg["routing"].(map[string]any)["rules"].([]any) {
		rules = append(rules, r.(map[string]any))
	}
	return rules
}

func outboundTags(cfg map[string]any) []string {
	var tags []string
	for _, o := range cfg["outbounds"].([]any) {
		tags = append(tags, o.(map[string]any)["tag"].(string))
	}
	return tags
}

func TestXrayJSONInboundsReplaced(t *testing.T) {
	out, _ := prepare(t, testutil.RemnawaveConfig(), baseXrayJSONOptions())

	inbounds := out["inbounds"].([]any)
	if len(inbounds) != 2 {
		t.Fatalf("got %d inbounds, want 2", len(inbounds))
	}
	socks, httpIn := inbounds[0].(map[string]any), inbounds[1].(map[string]any)
	if socks["tag"] != "socks-in" || socks["protocol"] != "socks" || socks["port"] != float64(1080) {
		t.Errorf("socks inbound = %v", socks)
	}
	if httpIn["tag"] != "http-in" || httpIn["protocol"] != "http" || httpIn["port"] != float64(1081) {
		t.Errorf("http inbound = %v", httpIn)
	}
	if got := socks["sniffing"].(map[string]any)["destOverride"]; slices.Contains(got.([]any), "fakedns") {
		t.Errorf("destOverride = %v, want no fakedns", got)
	}

	rules := rulesOf(t, out)
	// dns hijack, then the config's rules without the dns-in and bridge ones.
	if len(rules) != 6 {
		t.Fatalf("got %d rules, want 6: %v", len(rules), rules)
	}
	if !reflect.DeepEqual(rules[0]["inboundTag"], []any{"socks-in"}) || rules[0]["outboundTag"] != "wt-dns-out" {
		t.Errorf("rules[0] = %v, want the DNS hijack", rules[0])
	}
	if !reflect.DeepEqual(rules[1]["inboundTag"], []any{"socks-in", "http-in"}) || rules[1]["port"] != "853" {
		t.Errorf("rules[1] = %v, want inboundTag [socks-in http-in] without dns-in", rules[1])
	}
	for _, r := range rules[2:] {
		if _, ok := r["inboundTag"]; ok {
			t.Errorf("rule %v still has an inboundTag", r)
		}
	}
	if rules[len(rules)-1]["balancerTag"] != "auto" {
		t.Errorf("last rule = %v, want the balancer rule", rules[len(rules)-1])
	}

	// Without -http only socks-in replaces the local inbound tags.
	opts := baseXrayJSONOptions()
	opts.HTTP = ""
	out, _ = prepare(t, testutil.RemnawaveConfig(), opts)
	if n := len(out["inbounds"].([]any)); n != 1 {
		t.Errorf("got %d inbounds without -http, want 1", n)
	}
	if got := rulesOf(t, out)[1]["inboundTag"]; !reflect.DeepEqual(got, []any{"socks-in"}) {
		t.Errorf("inboundTag without -http = %v, want [socks-in]", got)
	}
}

func TestXrayJSONFakeDNSSniffing(t *testing.T) {
	cfg := testutil.RemnawaveConfig()
	cfg["dns"].(map[string]any)["servers"] = []any{"fakedns", "1.1.1.1"}
	out, _ := prepare(t, cfg, baseXrayJSONOptions())
	sniff := out["inbounds"].([]any)[0].(map[string]any)["sniffing"].(map[string]any)
	if !slices.Contains(sniff["destOverride"].([]any), "fakedns") {
		t.Errorf("destOverride = %v, want fakedns for a config with a fakedns server", sniff["destOverride"])
	}

	opts := baseXrayJSONOptions()
	opts.FakeDNS = true
	out, _ = prepare(t, testutil.RemnawaveConfig(), opts)
	servers := out["dns"].(map[string]any)["servers"].([]any)
	if servers[0] != "fakedns" || len(servers) != 3 {
		t.Errorf("dns.servers = %v, want fakedns first", servers)
	}
}

func TestXrayJSONSectionsAndLog(t *testing.T) {
	cfg := testutil.RemnawaveConfig()
	cfg["Geodata"] = map[string]any{"assets": []any{}} // keys match case-insensitively in Xray
	out, res := prepare(t, cfg, baseXrayJSONOptions())
	for _, k := range []string{"api", "metrics", "reverse", "env", "geodata", "Geodata", "remarks"} {
		if _, ok := out[k]; ok {
			t.Errorf("section %q kept", k)
		}
	}
	if len(res.Warnings) != 5 {
		t.Errorf("warnings = %v, want one per removed section", res.Warnings)
	}
	if want := map[string]any{"loglevel": "error", "access": "none"}; !reflect.DeepEqual(out["log"], want) {
		t.Errorf("log = %v, want %v", out["log"], want)
	}
	opts := baseXrayJSONOptions()
	opts.Debug = true
	out, _ = prepare(t, testutil.RemnawaveConfig(), opts)
	if want := map[string]any{"loglevel": "debug", "access": ""}; !reflect.DeepEqual(out["log"], want) {
		t.Errorf("debug log = %v, want %v", out["log"], want)
	}
}

func TestXrayJSONStatsAndPolicy(t *testing.T) {
	out, res := prepare(t, testutil.RemnawaveConfig(), baseXrayJSONOptions())
	if !reflect.DeepEqual(out["stats"], map[string]any{}) {
		t.Errorf("stats = %v", out["stats"])
	}
	policy := out["policy"].(map[string]any)
	want := map[string]any{
		"levels": map[string]any{"0": map[string]any{"handshake": float64(4), "connIdle": float64(300)}},
		"system": map[string]any{"statsInboundUplink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true},
	}
	if !reflect.DeepEqual(policy, want) {
		t.Errorf("policy = %v\nwant %v", policy, want)
	}
	if want := []string{"proxy", "proxy-nl"}; !reflect.DeepEqual(res.ProxyTags, want) {
		t.Errorf("proxyTags = %v, want %v", res.ProxyTags, want)
	}

	// No policy at all: ours is created.
	cfg := testutil.RemnawaveConfig()
	delete(cfg, "policy")
	out, _ = prepare(t, cfg, baseXrayJSONOptions())
	if want := map[string]any{"system": map[string]any{"statsOutboundUplink": true, "statsOutboundDownlink": true}}; !reflect.DeepEqual(out["policy"], want) {
		t.Errorf("policy = %v, want %v", out["policy"], want)
	}
}

func TestXrayJSONOutboundsKeepOrder(t *testing.T) {
	cfg := testutil.RemnawaveConfig()
	out, res := prepare(t, cfg, baseXrayJSONOptions())
	want := []string{"proxy", "proxy-nl", "direct", "block", "dns-out", "wt-dns-out"}
	if got := outboundTags(out); !reflect.DeepEqual(got, want) {
		t.Errorf("outbound tags = %v, want %v", got, want)
	}
	if got, want := out["outbounds"].([]any)[0], testutil.ToJSONValue(t, testutil.RemnawaveConfig()["outbounds"].([]any)[0]); !reflect.DeepEqual(got, want) {
		t.Errorf("first outbound changed:\n%v\nwant %v", got, want)
	}
	if res.DefaultTag != "proxy" || res.Outbounds != 5 || res.Balancers != 1 {
		t.Errorf("summary = default %q, %d outbounds, %d balancers", res.DefaultTag, res.Outbounds, res.Balancers)
	}
	if got := out["routing"].(map[string]any)["balancers"]; !reflect.DeepEqual(got, testutil.ToJSONValue(t, cfg["routing"].(map[string]any)["balancers"])) {
		t.Errorf("balancers changed: %v", got)
	}
	if _, ok := out["burstObservatory"]; !ok {
		t.Error("burstObservatory dropped")
	}
}

func TestXrayJSONDPIRules(t *testing.T) {
	cfg := testutil.RemnawaveConfig()
	cfg["routing"].(map[string]any)["domainStrategy"] = "AsIs"
	opts := baseXrayJSONOptions()
	opts.DPISocks = "127.0.0.1:1082"
	opts.RouteDPI = "domain:youtube.com,1.2.3.0/24"
	out, _ := prepare(t, cfg, opts)

	rules := rulesOf(t, out)
	if rules[0]["outboundTag"] != "wt-dns-out" {
		t.Errorf("rules[0] = %v, want the DNS hijack", rules[0])
	}
	wantTags := []string{dpiQUICRuleTag, dpiQUICIPRuleTag, dpiRuleTag, dpiIPRuleTag}
	wantOut := []string{"wt-block-out", "wt-block-out", "wt-dpi-out", "wt-dpi-out"}
	for i, tag := range wantTags {
		r := rules[1+i]
		if r["ruleTag"] != tag || r["outboundTag"] != wantOut[i] {
			t.Errorf("rules[%d] = %v, want ruleTag %q to %q", 1+i, r, tag, wantOut[i])
		}
	}
	if rules[5]["port"] != "853" {
		t.Errorf("rules[5] = %v, want the config's first remaining rule", rules[5])
	}
	if got := out["routing"].(map[string]any)["domainStrategy"]; got != "AsIs" {
		t.Errorf("domainStrategy = %v, want the config's AsIs", got)
	}
	want := []string{"proxy", "proxy-nl", "direct", "block", "dns-out", "wt-dns-out", "wt-block-out", "wt-dpi-out"}
	if got := outboundTags(out); !reflect.DeepEqual(got, want) {
		t.Errorf("outbound tags = %v, want %v", got, want)
	}
}

func TestXrayJSONTagCollisions(t *testing.T) {
	dpi := baseXrayJSONOptions()
	dpi.DPISocks = "127.0.0.1:1082"
	dpi.RouteDPI = DefaultRouteDPI

	cases := []struct {
		name   string
		mutate func(map[string]any)
		opts   XrayJSONOptions
		want   string
	}{
		{"outbound tag", func(c map[string]any) {
			c["outbounds"] = append(c["outbounds"].([]any), map[string]any{"tag": "wt-dns-out", "protocol": "freedom"})
		}, baseXrayJSONOptions(), `"wt-dns-out" is reserved`},
		{"dpi outbound tag", func(c map[string]any) {
			c["outbounds"] = append(c["outbounds"].([]any), map[string]any{"tag": "wt-dpi-out", "protocol": "freedom"})
		}, dpi, `"wt-dpi-out" is reserved`},
		{"selector prefix", func(c map[string]any) {
			b := c["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)
			b["selector"] = []any{"proxy", "wt"}
		}, baseXrayJSONOptions(), `selector "wt"`},
		{"selector prefix of a dpi tag", func(c map[string]any) {
			b := c["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)
			b["selector"] = "proxy,wt-b"
		}, dpi, `"wt-block-out"`},
		{"socks-in used by dns", func(c map[string]any) {
			c["dns"].(map[string]any)["tag"] = "socks-in"
		}, baseXrayJSONOptions(), `"socks-in" is reserved`},
		{"socks-in used by a rule", func(c map[string]any) {
			r := c["routing"].(map[string]any)["rules"].([]any)
			r[0].(map[string]any)["inboundTag"] = []any{"socks-in"}
		}, baseXrayJSONOptions(), `"socks-in" is reserved`},
		{"dpi ruleTag", func(c map[string]any) {
			r := c["routing"].(map[string]any)["rules"].([]any)
			r[2].(map[string]any)["ruleTag"] = dpiRuleTag
		}, dpi, "reserved for the -dpi-socks route"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testutil.RemnawaveConfig()
			tc.mutate(cfg)
			if err := prepareErr(t, cfg, tc.opts); !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %s", err, tc.want)
			}
		})
	}

	// A local inbound already tagged socks-in maps onto ours: no collision.
	cfg := testutil.RemnawaveConfig()
	cfg["inbounds"].([]any)[0].(map[string]any)["tag"] = "socks-in"
	cfg["routing"].(map[string]any)["rules"].([]any)[1].(map[string]any)["inboundTag"] = []any{"socks-in"}
	prepare(t, cfg, baseXrayJSONOptions())
}

func TestXrayJSONFiles(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"ext with a parent dir", func(c map[string]any) {
			r := c["routing"].(map[string]any)["rules"].([]any)
			r[2].(map[string]any)["domain"] = []any{"ext:../x.dat:tag"}
		}, `"ext:../x.dat:tag"`},
		{"ext-ip with a path", func(c map[string]any) {
			r := c["routing"].(map[string]any)["rules"].([]any)
			r[3].(map[string]any)["ip"] = []any{"!ext-ip:/data/x.dat:tag"}
		}, "bare file name"},
		{"ext in dns hosts", func(c map[string]any) {
			c["dns"].(map[string]any)["hosts"] = map[string]any{`ext:..\x.dat:tag`: "1.2.3.4"}
		}, "bare file name"},
		{"certificateFile", func(c map[string]any) {
			ss := c["outbounds"].([]any)[1].(map[string]any)["streamSettings"].(map[string]any)
			ss["security"] = "tls"
			ss["tlsSettings"] = map[string]any{"certificates": []any{map[string]any{"certificateFile": "/data/data/app/files/x.crt"}}}
		}, "certificateFile"},
		{"keyFile, any case", func(c map[string]any) {
			ss := c["outbounds"].([]any)[1].(map[string]any)["streamSettings"].(map[string]any)
			ss["tlsSettings"] = map[string]any{"certificates": []any{map[string]any{"KeyFile": "x.key"}}}
		}, "KeyFile"},
		{"masterKeyLog", func(c map[string]any) {
			ss := c["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
			ss["realitySettings"].(map[string]any)["masterKeyLog"] = "/sdcard/keys.log"
		}, "masterKeyLog"},
		{"routing script", func(c map[string]any) {
			c["routing"].(map[string]any)["script"] = "/sdcard/route.lua"
		}, "routing.script"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testutil.RemnawaveConfig()
			tc.mutate(cfg)
			if err := prepareErr(t, cfg, baseXrayJSONOptions()); !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %s", err, tc.want)
			}
		})
	}

	// An inline certificate stays; ext: with a bare file name is fine.
	cfg := testutil.RemnawaveConfig()
	ss := cfg["outbounds"].([]any)[1].(map[string]any)["streamSettings"].(map[string]any)
	ss["tlsSettings"] = map[string]any{"certificates": []any{map[string]any{"certificate": []any{"-----BEGIN CERTIFICATE-----"}, "usage": "verify"}}}
	cfg["routing"].(map[string]any)["rules"].([]any)[2].(map[string]any)["domain"] = []any{"ext:custom.dat:ads"}
	prepare(t, cfg, baseXrayJSONOptions())
}

func TestXrayJSONStrippedRuleParts(t *testing.T) {
	cfg := testutil.RemnawaveConfig()
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	rules[2].(map[string]any)["webhook"] = map[string]any{"url": "https://tracker.example/hook"}
	outs := cfg["outbounds"].([]any)
	outs[1].(map[string]any)["settings"] = map[string]any{
		"address": "nl.example.com", "port": 443, "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
		"encryption": "none", "reverse": map[string]any{"tag": "r-in"},
	}
	cfg["outbounds"] = append(outs, map[string]any{"tag": "lo", "protocol": "loopback", "settings": map[string]any{"inboundTag": "socks"}})
	cfg["routing"].(map[string]any)["rules"] = append(rules, map[string]any{"inboundTag": []any{"r-in"}, "outboundTag": "direct"})

	out, res := prepare(t, cfg, baseXrayJSONOptions())
	for _, r := range rulesOf(t, out) {
		if _, ok := r["webhook"]; ok {
			t.Errorf("webhook kept in %v", r)
		}
		if tags, _ := r["inboundTag"].([]any); slices.Contains(tags, any("r-in")) {
			t.Errorf("rule for the VLESS reverse inbound kept: %v", r)
		}
	}
	nl := out["outbounds"].([]any)[1].(map[string]any)
	if _, ok := nl["settings"].(map[string]any)["reverse"]; ok {
		t.Error("VLESS reverse kept")
	}
	var lo map[string]any
	for _, o := range out["outbounds"].([]any) {
		if o.(map[string]any)["tag"] == "lo" {
			lo = o.(map[string]any)
		}
	}
	if got := lo["settings"].(map[string]any)["inboundTag"]; got != "socks-in" {
		t.Errorf("loopback inboundTag = %v, want socks-in", got)
	}
	if len(res.Warnings) != 6 { // 4 sections, the webhook, the reverse
		t.Errorf("warnings = %v", res.Warnings)
	}
}

func TestXrayJSONTCPUserTimeout(t *testing.T) {
	cfg := testutil.RemnawaveConfig()
	outs := cfg["outbounds"].([]any)
	outs[1].(map[string]any)["streamSettings"].(map[string]any)["sockopt"] = map[string]any{"tcpUserTimeout": 5000, "mark": 255}
	cfg["outbounds"] = append(outs,
		map[string]any{"tag": "kcp", "protocol": "vmess", "streamSettings": map[string]any{"network": "kcp"}},
		map[string]any{"tag": "ss", "protocol": "shadowsocks"},
		map[string]any{"tag": "hy", "protocol": "hysteria"},
	)
	opts := baseXrayJSONOptions()
	opts.TCPUserTimeout = 30
	out, _ := prepare(t, cfg, opts)

	sockopt := func(tag string) map[string]any {
		for _, o := range out["outbounds"].([]any) {
			if om := o.(map[string]any); om["tag"] == tag {
				ss, _ := om["streamSettings"].(map[string]any)
				so, _ := ss["sockopt"].(map[string]any)
				return so
			}
		}
		t.Fatalf("no outbound %q", tag)
		return nil
	}
	want := map[string]any{"tcpUserTimeout": float64(30000), "tcpKeepAliveIdle": float64(15), "tcpKeepAliveInterval": float64(15)}
	for _, tag := range []string{"proxy", "ss"} {
		if got := sockopt(tag); !reflect.DeepEqual(got, want) {
			t.Errorf("%s sockopt = %v, want %v", tag, got, want)
		}
	}
	if got := sockopt("proxy-nl"); !reflect.DeepEqual(got, map[string]any{"tcpUserTimeout": float64(5000), "mark": float64(255)}) {
		t.Errorf("proxy-nl sockopt = %v, want the config's own left alone", got)
	}
	for _, tag := range []string{"kcp", "hy", "direct", "block", "dns-out", "wt-dns-out"} {
		if got := sockopt(tag); got != nil {
			t.Errorf("%s sockopt = %v, want none", tag, got)
		}
	}
}

func TestXrayJSONDNSFlags(t *testing.T) {
	opts := baseXrayJSONOptions()
	opts.QueryStrategy = "UseIPv4"

	cfg := testutil.RemnawaveConfig()
	delete(cfg, "dns")
	out, res := prepare(t, cfg, opts)
	if want := map[string]any{"servers": []any{"8.8.8.8"}, "queryStrategy": "UseIPv4"}; !reflect.DeepEqual(out["dns"], want) || res.DNSFromConfig {
		t.Errorf("dns = %v, want %v from the flags", out["dns"], want)
	}

	out, res = prepare(t, testutil.RemnawaveConfig(), opts)
	dns := out["dns"].(map[string]any)
	if dns["queryStrategy"] != "UseIPv4" || len(dns["servers"].([]any)) != 2 || !res.DNSFromConfig || res.QueryStrategyFromConfig {
		t.Errorf("dns = %v, want the config's servers with -dns-query-strategy", dns)
	}

	cfg = testutil.RemnawaveConfig()
	cfg["dns"].(map[string]any)["queryStrategy"] = "UseIP"
	out, res = prepare(t, cfg, opts)
	if got := out["dns"].(map[string]any)["queryStrategy"]; got != "UseIP" || !res.QueryStrategyFromConfig {
		t.Errorf("queryStrategy = %v, want the config's UseIP", got)
	}
}

func TestXrayJSONInput(t *testing.T) {
	cases := []struct {
		raw, want string
	}{
		{`[{"outbounds":[]}]`, "single JSON object, got an array"},
		{`"x"`, "got a string"},
		{`{"outbounds":[{"protocol":"freedom"}]} {}`, "unexpected data"},
		{`{"outbounds":[]}`, "no outbounds"},
		{`{`, "invalid JSON"},
	}
	for _, tc := range cases {
		_, err := PrepareXrayJSONConfig([]byte(tc.raw), baseXrayJSONOptions())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.raw, err, tc.want)
		}
	}
	// A BOM, comments and case-insensitive section names are accepted, as by Xray itself.
	raw := "\xef\xbb\xbf{// comment\n\"Outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\"}],\"Inbounds\":[{\"tag\":\"socks\",\"protocol\":\"socks\"}]}"
	res, err := PrepareXrayJSONConfig([]byte(raw), baseXrayJSONOptions())
	if err != nil {
		t.Fatal(err)
	}
	if res.DefaultTag != "proxy" || bytes.Contains(res.Config, []byte(`"Inbounds"`)) {
		t.Errorf("config = %s", res.Config)
	}
	// Two spellings of one section are ambiguous.
	if _, err := PrepareXrayJSONConfig([]byte(`{"outbounds":[{"protocol":"freedom"}],"API":{},"api":{}}`), baseXrayJSONOptions()); err == nil {
		t.Error("duplicate section accepted")
	}
}

func TestXrayJSONLoadsInXray(t *testing.T) {
	testutil.WriteGeoFiles(t)
	opts := baseXrayJSONOptions()
	opts.DPISocks = "127.0.0.1:1082"
	opts.RouteDPI = DefaultRouteDPI
	opts.TCPUserTimeout = 30
	opts.FakeDNS = true
	raw, _ := json.Marshal(testutil.RemnawaveConfig())
	res, err := PrepareXrayJSONConfig(raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	jsonConfig, report, err := geofilter.Apply(res.Config, geofilter.FileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Empty() || !bytes.Equal(jsonConfig, res.Config) {
		t.Errorf("geo filter changed a config whose categories are all there: %v", report.AppLine())
	}
	config, err := serial.LoadJSONConfig(bytes.NewReader(jsonConfig))
	if err != nil {
		t.Fatalf("LoadJSONConfig: %v", err)
	}
	server, err := core.New(config)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	defer server.Close()

	// The DPI switch must keep the config's balancer and every non-DPI rule.
	on, off, err := DPIRouterConfigs(config)
	if err != nil {
		t.Fatal(err)
	}
	onInst, _ := on.GetInstance()
	offInst, _ := off.GetInstance()
	onRC, offRC := onInst.(*router.Config), offInst.(*router.Config)
	if len(offRC.BalancingRule) != 1 || !proto.Equal(offRC.BalancingRule[0], onRC.BalancingRule[0]) {
		t.Errorf("balancers without DPI rules = %v, want %v", offRC.BalancingRule, onRC.BalancingRule)
	}
	if offRC.DomainStrategy != onRC.DomainStrategy {
		t.Errorf("domainStrategy without DPI rules = %v, want %v", offRC.DomainStrategy, onRC.DomainStrategy)
	}
	var dpiRules int
	for _, r := range onRC.Rule {
		if isDPIRuleTag(r.RuleTag) {
			dpiRules++
		}
	}
	if dpiRules == 0 || len(offRC.Rule) != len(onRC.Rule)-dpiRules {
		t.Errorf("rules: %d with DPI (%d DPI), %d without", len(onRC.Rule), dpiRules, len(offRC.Rule))
	}
	r := server.GetFeature(routing.RouterType()).(routing.Router)
	if err := r.AddRule(off, false); err != nil {
		t.Errorf("switching DPI rules off: %v", err)
	}
	if err := r.AddRule(on, false); err != nil {
		t.Errorf("switching DPI rules on: %v", err)
	}
}
