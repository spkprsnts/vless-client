package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/proto"
)

// remnawaveConfig is a synthetic client config in the style of a Remnawave/Happ JSON
// subscription entry.
func remnawaveConfig() map[string]any {
	pbk := make([]byte, 32)
	for i := range pbk {
		pbk[i] = byte(i + 1)
	}
	reality := func(sni string) map[string]any {
		return map[string]any{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]any{
				"serverName":  sni,
				"fingerprint": "chrome",
				"publicKey":   base64.RawURLEncoding.EncodeToString(pbk),
				"shortId":     "6ba85179e30d4fc2",
			},
		}
	}
	vless := func(tag, host string) map[string]any {
		return map[string]any{
			"tag":      tag,
			"protocol": "vless",
			"settings": map[string]any{"vnext": []any{map[string]any{
				"address": host,
				"port":    443,
				"users": []any{map[string]any{
					"id":         "b831381d-6324-4d53-ad4f-8cda48b30811",
					"encryption": "none",
					"flow":       "xtls-rprx-vision",
				}},
			}}},
			"streamSettings": reality("www.microsoft.com"),
		}
	}
	return map[string]any{
		"remarks": "Germany",
		"log":     map[string]any{"loglevel": "warning", "access": "/sdcard/xray/access.log", "error": "/sdcard/xray/error.log"},
		"api":     map[string]any{"tag": "api", "services": []any{"StatsService"}},
		"metrics": map[string]any{"tag": "metrics"},
		"reverse": map[string]any{"bridges": []any{map[string]any{"tag": "bridge", "domain": "r.example.com"}}},
		"env":     map[string]any{"XRAY_LOCATION_ASSET": "/data/local/tmp"},
		"stats":   map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{"0": map[string]any{"handshake": 4, "connIdle": 300}},
			"system": map[string]any{"statsInboundUplink": true},
		},
		"dns": map[string]any{
			"servers": []any{"1.1.1.1", map[string]any{"address": "8.8.8.8", "domains": []any{"geosite:google"}}},
		},
		"inbounds": []any{
			map[string]any{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": map[string]any{"udp": true}},
			map[string]any{"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http"},
			map[string]any{"tag": "dns-in", "port": 10853, "listen": "127.0.0.1", "protocol": "dokodemo-door",
				"settings": map[string]any{"address": "1.1.1.1", "port": 53, "network": "tcp,udp"}},
		},
		"outbounds": []any{
			vless("proxy", "de.example.com"),
			vless("proxy-nl", "nl.example.com"),
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
			map[string]any{"tag": "dns-out", "protocol": "dns"},
		},
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"balancers": []any{map[string]any{
				"tag":      "auto",
				"selector": []any{"proxy"},
				"strategy": map[string]any{"type": "leastPing"},
			}},
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"dns-in"}, "outboundTag": "dns-out"},
				map[string]any{"type": "field", "inboundTag": []any{"socks", "http", "dns-in"}, "port": "853", "outboundTag": "block"},
				map[string]any{"type": "field", "domain": []any{"geosite:category-ads-all"}, "outboundTag": "block"},
				map[string]any{"type": "field", "ip": []any{"geoip:private"}, "outboundTag": "direct"},
				map[string]any{"type": "field", "network": "udp", "port": "6881-6889", "outboundTag": "block"},
				map[string]any{"type": "field", "inboundTag": "bridge", "outboundTag": "direct"},
				map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "auto"},
			},
		},
		"burstObservatory": map[string]any{
			"subjectSelector": []any{"proxy"},
			"pingConfig": map[string]any{
				"destination": "https://www.gstatic.com/generate_204",
				"interval":    "1m",
				"sampling":    2,
				"timeout":     "5s",
			},
		},
	}
}

func baseXrayJSONOptions() xrayJSONOptions {
	return xrayJSONOptions{
		listen: "127.0.0.1:1080",
		http:   "127.0.0.1:1081",
		dns:    []string{"8.8.8.8"},
	}
}

// prepare runs prepareXrayJSONConfig on cfg and decodes the result back into a map.
func prepare(t *testing.T, cfg map[string]any, opts xrayJSONOptions) (map[string]any, *xrayJSONResult) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := prepareXrayJSONConfig(raw, opts)
	if err != nil {
		t.Fatalf("prepareXrayJSONConfig: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(res.config, &out); err != nil {
		t.Fatal(err)
	}
	return out, res
}

func prepareErr(t *testing.T, cfg map[string]any, opts xrayJSONOptions) error {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = prepareXrayJSONConfig(raw, opts)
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

func toJSONValue(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestXrayJSONInboundsReplaced(t *testing.T) {
	out, _ := prepare(t, remnawaveConfig(), baseXrayJSONOptions())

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
	opts.http = ""
	out, _ = prepare(t, remnawaveConfig(), opts)
	if n := len(out["inbounds"].([]any)); n != 1 {
		t.Errorf("got %d inbounds without -http, want 1", n)
	}
	if got := rulesOf(t, out)[1]["inboundTag"]; !reflect.DeepEqual(got, []any{"socks-in"}) {
		t.Errorf("inboundTag without -http = %v, want [socks-in]", got)
	}
}

func TestXrayJSONFakeDNSSniffing(t *testing.T) {
	cfg := remnawaveConfig()
	cfg["dns"].(map[string]any)["servers"] = []any{"fakedns", "1.1.1.1"}
	out, _ := prepare(t, cfg, baseXrayJSONOptions())
	sniff := out["inbounds"].([]any)[0].(map[string]any)["sniffing"].(map[string]any)
	if !slices.Contains(sniff["destOverride"].([]any), "fakedns") {
		t.Errorf("destOverride = %v, want fakedns for a config with a fakedns server", sniff["destOverride"])
	}

	opts := baseXrayJSONOptions()
	opts.fakeDNS = true
	out, _ = prepare(t, remnawaveConfig(), opts)
	servers := out["dns"].(map[string]any)["servers"].([]any)
	if servers[0] != "fakedns" || len(servers) != 3 {
		t.Errorf("dns.servers = %v, want fakedns first", servers)
	}
}

func TestXrayJSONSectionsAndLog(t *testing.T) {
	cfg := remnawaveConfig()
	cfg["Geodata"] = map[string]any{"assets": []any{}} // keys match case-insensitively in Xray
	out, res := prepare(t, cfg, baseXrayJSONOptions())
	for _, k := range []string{"api", "metrics", "reverse", "env", "geodata", "Geodata", "remarks"} {
		if _, ok := out[k]; ok {
			t.Errorf("section %q kept", k)
		}
	}
	if len(res.warnings) != 5 {
		t.Errorf("warnings = %v, want one per removed section", res.warnings)
	}
	if want := map[string]any{"loglevel": "error", "access": "none"}; !reflect.DeepEqual(out["log"], want) {
		t.Errorf("log = %v, want %v", out["log"], want)
	}
	opts := baseXrayJSONOptions()
	opts.debug = true
	out, _ = prepare(t, remnawaveConfig(), opts)
	if want := map[string]any{"loglevel": "debug", "access": ""}; !reflect.DeepEqual(out["log"], want) {
		t.Errorf("debug log = %v, want %v", out["log"], want)
	}
}

func TestXrayJSONStatsAndPolicy(t *testing.T) {
	out, res := prepare(t, remnawaveConfig(), baseXrayJSONOptions())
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
	if want := []string{"proxy", "proxy-nl"}; !reflect.DeepEqual(res.proxyTags, want) {
		t.Errorf("proxyTags = %v, want %v", res.proxyTags, want)
	}

	// No policy at all: ours is created.
	cfg := remnawaveConfig()
	delete(cfg, "policy")
	out, _ = prepare(t, cfg, baseXrayJSONOptions())
	if want := map[string]any{"system": map[string]any{"statsOutboundUplink": true, "statsOutboundDownlink": true}}; !reflect.DeepEqual(out["policy"], want) {
		t.Errorf("policy = %v, want %v", out["policy"], want)
	}
}

func TestXrayJSONOutboundsKeepOrder(t *testing.T) {
	cfg := remnawaveConfig()
	out, res := prepare(t, cfg, baseXrayJSONOptions())
	want := []string{"proxy", "proxy-nl", "direct", "block", "dns-out", "wt-dns-out"}
	if got := outboundTags(out); !reflect.DeepEqual(got, want) {
		t.Errorf("outbound tags = %v, want %v", got, want)
	}
	if got, want := out["outbounds"].([]any)[0], toJSONValue(t, remnawaveConfig()["outbounds"].([]any)[0]); !reflect.DeepEqual(got, want) {
		t.Errorf("first outbound changed:\n%v\nwant %v", got, want)
	}
	if res.defaultTag != "proxy" || res.outbounds != 5 || res.balancers != 1 {
		t.Errorf("summary = default %q, %d outbounds, %d balancers", res.defaultTag, res.outbounds, res.balancers)
	}
	if got := out["routing"].(map[string]any)["balancers"]; !reflect.DeepEqual(got, toJSONValue(t, cfg["routing"].(map[string]any)["balancers"])) {
		t.Errorf("balancers changed: %v", got)
	}
	if _, ok := out["burstObservatory"]; !ok {
		t.Error("burstObservatory dropped")
	}
}

func TestXrayJSONDPIRules(t *testing.T) {
	cfg := remnawaveConfig()
	cfg["routing"].(map[string]any)["domainStrategy"] = "AsIs"
	opts := baseXrayJSONOptions()
	opts.dpiSocks = "127.0.0.1:1082"
	opts.routeDPI = "domain:youtube.com,1.2.3.0/24"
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
	dpi.dpiSocks = "127.0.0.1:1082"
	dpi.routeDPI = defaultRouteDPI

	cases := []struct {
		name   string
		mutate func(map[string]any)
		opts   xrayJSONOptions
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
			cfg := remnawaveConfig()
			tc.mutate(cfg)
			if err := prepareErr(t, cfg, tc.opts); !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %s", err, tc.want)
			}
		})
	}

	// A local inbound already tagged socks-in maps onto ours: no collision.
	cfg := remnawaveConfig()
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
			cfg := remnawaveConfig()
			tc.mutate(cfg)
			if err := prepareErr(t, cfg, baseXrayJSONOptions()); !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %s", err, tc.want)
			}
		})
	}

	// An inline certificate stays; ext: with a bare file name is fine.
	cfg := remnawaveConfig()
	ss := cfg["outbounds"].([]any)[1].(map[string]any)["streamSettings"].(map[string]any)
	ss["tlsSettings"] = map[string]any{"certificates": []any{map[string]any{"certificate": []any{"-----BEGIN CERTIFICATE-----"}, "usage": "verify"}}}
	cfg["routing"].(map[string]any)["rules"].([]any)[2].(map[string]any)["domain"] = []any{"ext:custom.dat:ads"}
	prepare(t, cfg, baseXrayJSONOptions())
}

func TestXrayJSONStrippedRuleParts(t *testing.T) {
	cfg := remnawaveConfig()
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
	if len(res.warnings) != 6 { // 4 sections, the webhook, the reverse
		t.Errorf("warnings = %v", res.warnings)
	}
}

func TestXrayJSONTCPUserTimeout(t *testing.T) {
	cfg := remnawaveConfig()
	outs := cfg["outbounds"].([]any)
	outs[1].(map[string]any)["streamSettings"].(map[string]any)["sockopt"] = map[string]any{"tcpUserTimeout": 5000, "mark": 255}
	cfg["outbounds"] = append(outs,
		map[string]any{"tag": "kcp", "protocol": "vmess", "streamSettings": map[string]any{"network": "kcp"}},
		map[string]any{"tag": "ss", "protocol": "shadowsocks"},
		map[string]any{"tag": "hy", "protocol": "hysteria"},
	)
	opts := baseXrayJSONOptions()
	opts.tcpUserTimeout = 30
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
	opts.queryStrategy = "UseIPv4"

	cfg := remnawaveConfig()
	delete(cfg, "dns")
	out, res := prepare(t, cfg, opts)
	if want := map[string]any{"servers": []any{"8.8.8.8"}, "queryStrategy": "UseIPv4"}; !reflect.DeepEqual(out["dns"], want) || res.dnsFromConfig {
		t.Errorf("dns = %v, want %v from the flags", out["dns"], want)
	}

	out, res = prepare(t, remnawaveConfig(), opts)
	dns := out["dns"].(map[string]any)
	if dns["queryStrategy"] != "UseIPv4" || len(dns["servers"].([]any)) != 2 || !res.dnsFromConfig || res.queryStrategyFromConfig {
		t.Errorf("dns = %v, want the config's servers with -dns-query-strategy", dns)
	}

	cfg = remnawaveConfig()
	cfg["dns"].(map[string]any)["queryStrategy"] = "UseIP"
	out, res = prepare(t, cfg, opts)
	if got := out["dns"].(map[string]any)["queryStrategy"]; got != "UseIP" || !res.queryStrategyFromConfig {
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
		_, err := prepareXrayJSONConfig([]byte(tc.raw), baseXrayJSONOptions())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.raw, err, tc.want)
		}
	}
	// A BOM, comments and case-insensitive section names are accepted, as by Xray itself.
	raw := "\xef\xbb\xbf{// comment\n\"Outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\"}],\"Inbounds\":[{\"tag\":\"socks\",\"protocol\":\"socks\"}]}"
	res, err := prepareXrayJSONConfig([]byte(raw), baseXrayJSONOptions())
	if err != nil {
		t.Fatal(err)
	}
	if res.defaultTag != "proxy" || bytes.Contains(res.config, []byte(`"Inbounds"`)) {
		t.Errorf("config = %s", res.config)
	}
	// Two spellings of one section are ambiguous.
	if _, err := prepareXrayJSONConfig([]byte(`{"outbounds":[{"protocol":"freedom"}],"API":{},"api":{}}`), baseXrayJSONOptions()); err == nil {
		t.Error("duplicate section accepted")
	}
}

// writeGeoFiles writes minimal geosite.dat/geoip.dat with the codes the test config uses into a
// temporary directory and points Xray's asset lookup at it.
func writeGeoFiles(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	site, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{
		{Code: "CATEGORY-ADS-ALL", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "ads.example"}}},
		{Code: "GOOGLE", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "google.com"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ip, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{
		{Code: "PRIVATE", Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"geosite.dat": site, "geoip.dat": ip} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("XRAY_LOCATION_ASSET", dir)
}

func TestXrayJSONLoadsInXray(t *testing.T) {
	writeGeoFiles(t)
	opts := baseXrayJSONOptions()
	opts.dpiSocks = "127.0.0.1:1082"
	opts.routeDPI = defaultRouteDPI
	opts.tcpUserTimeout = 30
	opts.fakeDNS = true
	raw, _ := json.Marshal(remnawaveConfig())
	res, err := prepareXrayJSONConfig(raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	jsonConfig, report, err := applyGeoFilter(res.config, geoFileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if !report.empty() || !bytes.Equal(jsonConfig, res.config) {
		t.Errorf("geo filter changed a config whose categories are all there: %v", report.appLine())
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
	on, off, err := dpiRouterConfigs(config)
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

func TestGeoFilterMissingFiles(t *testing.T) {
	t.Setenv("XRAY_LOCATION_ASSET", t.TempDir())
	cfg := remnawaveConfig()
	before := toJSONValue(t, cfg)
	_, err := filterGeoConfig(cfg, geoFileCodes)
	if err == nil || !strings.Contains(err.Error(), "geo files are missing: geoip.dat, geosite.dat") {
		t.Errorf("error = %v", err)
	}
	if !reflect.DeepEqual(toJSONValue(t, cfg), before) {
		t.Error("entries dropped although the files are missing")
	}
}

// firstCandidateChain is the outbounds of the first candidate selectTestCandidates picks.
func firstCandidateChain(cfg map[string]any) ([]any, error) {
	c, err := selectTestCandidates(cfg)
	if err != nil {
		return nil, err
	}
	all, byTag, err := parseTestOutbounds(cfg)
	if err != nil {
		return nil, err
	}
	return testOutboundChain(all, byTag, c.outbounds[0])
}

func TestSelectTestOutbounds(t *testing.T) {
	tags := func(list []any) []string {
		var out []string
		for _, o := range list {
			out = append(out, o.(map[string]any)["tag"].(string))
		}
		return out
	}

	cfg := remnawaveConfig()
	got, err := firstCandidateChain(cfg)
	if err != nil || !reflect.DeepEqual(tags(got), []string{"proxy"}) {
		t.Errorf("selected %v, %v; want [proxy]", tags(got), err)
	}

	// No "proxy" tag: the first outbound of a proxy protocol, then its dialerProxy chain.
	cfg = map[string]any{"outbounds": []any{
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "de", "protocol": "trojan", "streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "hop1"}}},
		map[string]any{"tag": "nl", "protocol": "vless"},
		map[string]any{"tag": "hop2", "protocol": "socks"},
		map[string]any{"tag": "hop1", "protocol": "vmess", "proxySettings": map[string]any{"tag": "hop2"}},
	}}
	got, err = firstCandidateChain(cfg)
	if err != nil || !reflect.DeepEqual(tags(got), []string{"de", "hop1", "hop2"}) {
		t.Errorf("selected %v, %v; want [de hop1 hop2]", tags(got), err)
	}

	for name, outs := range map[string][]any{
		"missing hop": {map[string]any{"tag": "a", "protocol": "vless", "streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "nope"}}}},
		"loop": {
			map[string]any{"tag": "a", "protocol": "vless", "streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "b"}}},
			map[string]any{"tag": "b", "protocol": "vless", "streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "a"}}},
		},
		"no proxy": {map[string]any{"tag": "direct", "protocol": "freedom"}},
	} {
		if _, err := firstCandidateChain(map[string]any{"outbounds": outs}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestBuildTestConfig(t *testing.T) {
	opts := linkTestOptions{dns: []string{"9.9.9.9"}, queryStrategy: "UseIPv4"}
	cfg := remnawaveConfig()
	proxy := cfg["outbounds"].([]any)[0].(map[string]any)
	proxy["mux"] = map[string]any{"enabled": true, "concurrency": 8}
	proxy["streamSettings"].(map[string]any)["sockopt"] = map[string]any{"dialerProxy": "direct"}

	xcfg, err := buildTestConfig(cfg, opts, 0)
	if err != nil {
		t.Fatal(err)
	}
	outs := xcfg["outbounds"].([]any)
	if len(outs) != 2 || outs[0].(map[string]any)["tag"] != "proxy" || outs[1].(map[string]any)["tag"] != "direct" {
		t.Errorf("outbounds = %v", outs)
	}
	if _, ok := outs[0].(map[string]any)["mux"]; ok {
		t.Error("mux kept")
	}
	if _, ok := xcfg["routing"]; ok {
		t.Error("routing kept")
	}
	if dns := xcfg["dns"].(map[string]any); len(dns["servers"].([]any)) != 2 || dns["queryStrategy"] != "UseIPv4" {
		t.Errorf("dns = %v, want the config's", dns)
	}

	delete(cfg, "dns")
	xcfg, err = buildTestConfig(cfg, opts, 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]any{"servers": []string{"9.9.9.9"}, "queryStrategy": "UseIPv4"}; !reflect.DeepEqual(xcfg["dns"], want) {
		t.Errorf("dns = %v, want %v", xcfg["dns"], want)
	}

	proxy["streamSettings"].(map[string]any)["tlsSettings"] = map[string]any{"certificates": []any{map[string]any{"keyFile": "/x"}}}
	if _, err := buildTestConfig(cfg, opts, 0); err == nil || !strings.Contains(err.Error(), "keyFile") {
		t.Errorf("error = %v, want keyFile rejected", err)
	}
}

func TestBuildTestConfigLoadsInXray(t *testing.T) {
	writeGeoFiles(t)
	xcfg, err := buildTestConfig(remnawaveConfig(), linkTestOptions{dns: []string{"8.8.8.8"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	xcfg["log"] = map[string]any{"loglevel": "none"}
	raw, _ := json.Marshal(xcfg)
	config, err := serial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadJSONConfig: %v", err)
	}
	server, err := core.New(config)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	server.Close()
}
