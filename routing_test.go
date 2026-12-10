package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	xdns "github.com/xtls/xray-core/app/dns"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func mustRouting(t *testing.T, src string) *routingConfig {
	t.Helper()
	c, err := parseRoutingConfig([]byte(src))
	if err != nil {
		t.Fatalf("parseRoutingConfig: %v", err)
	}
	return c
}

const exampleRouting = `{
  "default": "proxy",
  "rules": [
    {"name": "Блок QUIC", "enabled": true, "action": "block", "network": "udp", "port": "443"},
    {"name": "Торренты напрямую", "action": "direct", "protocol": ["bittorrent"]},
    {
      "action": "direct",
      "domain": ["geosite:category-ru", "domain:example.ru", "full:a.b.c", "keyword:bank", "regexp:^.+\\.ru$"],
      "ip": ["geoip:ru", "geoip:private", "10.0.0.0/8", "1.2.3.4"]
    },
    {"action": "dpi"}
  ]
}`

func TestParseRoutingExample(t *testing.T) {
	c := mustRouting(t, exampleRouting)
	if c.defaultDirect {
		t.Error("default is direct")
	}
	want := []routeRule{
		{num: 1, name: "Блок QUIC", action: "block", network: "udp", port: "443"},
		{num: 2, name: "Торренты напрямую", action: "direct", protocol: []string{"bittorrent"}},
		{num: 3, action: "direct",
			domain: []string{"geosite:category-ru", "domain:example.ru", "full:a.b.c", "keyword:bank", `regexp:^.+\.ru$`},
			ip:     []string{"geoip:ru", "geoip:private", "10.0.0.0/8", "1.2.3.4"}},
		{num: 4, action: "dpi"},
	}
	if !reflect.DeepEqual(c.rules, want) {
		t.Errorf("rules = %+v\nwant    %+v", c.rules, want)
	}
}

func TestParseRoutingFields(t *testing.T) {
	c := mustRouting(t, `{"default": "Direct", "rules": [
		{"action": "proxy", "port": "80, 443 ,1000-2000", "network": " udp , tcp ", "protocol": ["TLS", "quic", "tls"]},
		{"action": "block", "enabled": false, "domain": [""]},
		{"action": "nonsense", "enabled": false},
		{"action": "BLOCK", "port": 8443},
		{"action": "direct", "domain": ["ext:my.dat:ru", "dotless:", "example.com"], "ip": ["geoip:!ru", "2001:db8::/32", "::1", "ext:my.dat:x"], "port": null, "network": ""},
		{"action": "dpi", "domain": [], "ip": null}
	]}`)
	if !c.defaultDirect {
		t.Error(`"Direct" not read as direct`)
	}
	want := []routeRule{
		{num: 1, action: "proxy", port: "80,443,1000-2000", network: "tcp,udp", protocol: []string{"tls", "quic"}},
		{num: 4, action: "block", port: "8443"},
		{num: 5, action: "direct", domain: []string{"ext:my.dat:ru", "dotless:", "example.com"}, ip: []string{"geoip:!ru", "2001:db8::/32", "::1", "ext:my.dat:x"}},
		{num: 6, action: "dpi"},
	}
	if !reflect.DeepEqual(c.rules, want) {
		t.Errorf("rules = %+v\nwant    %+v", c.rules, want)
	}

	// No "default", no "rules", or empty ones.
	for _, src := range []string{`{}`, `{"rules": []}`, `{"default": "proxy", "rules": null}`} {
		c := mustRouting(t, src)
		if c.defaultDirect || len(c.rules) != 0 {
			t.Errorf("%s: %+v", src, c)
		}
	}
}

func TestParseRoutingErrors(t *testing.T) {
	for _, tc := range []struct {
		src  string
		want []string // substrings of the error
	}{
		{`{"rules": [{"action": "block", "port": "443"}, {"name": "Опечатка", "action": "block", "domian": ["x"]}]}`, []string{`rule 2 ("Опечатка")`, `unknown field "domian"`}},
		{`{"rules": [{"action": "block", "prot": "443"}]}`, []string{"rule 1:", `unknown field "prot"`}},
		{`{"rules": [{"action": "block", "enabled": false, "prot": "443"}]}`, []string{"rule 1:", `unknown field "prot"`}},
		{`{"default": "proxy", "rule": []}`, []string{`unknown field "rule"`, "top-level"}},
		{`{"rules": [{}]}`, []string{"rule 1:", `"action" is required`}},
		{`{"rules": [{"name": "Пусто", "action": "block"}]}`, []string{`rule 1 ("Пусто")`, "no conditions"}},
		{`{"rules": [{"action": "direct", "domain": [], "ip": []}]}`, []string{"rule 1:", "no conditions"}},
		{`{"rules": [{"action": "allow", "port": "1"}]}`, []string{"rule 1:", `invalid "action" "allow"`}},
		{`{"default": "block"}`, []string{`invalid "default" "block"`}},
		{`{"rules": [{"action": "block", "port": "0"}]}`, []string{"rule 1:", `invalid "port"`, "out of range"}},
		{`{"rules": [{"action": "block", "port": "70000"}]}`, []string{`invalid "port"`, "out of range"}},
		{`{"rules": [{"action": "block", "port": "2000-1000"}]}`, []string{`invalid "port"`, "starts after it ends"}},
		{`{"rules": [{"action": "block", "port": "https"}]}`, []string{`invalid "port"`, "not a port number"}},
		{`{"rules": [{"action": "block", "port": "80,"}]}`, []string{`invalid "port"`, "empty item"}},
		{`{"rules": [{"action": "block", "port": "1-2-3"}]}`, []string{`invalid "port"`}},
		{`{"rules": [{"action": "block", "port": true}]}`, []string{`"port" must be`}},
		{`{"rules": [{"action": "block", "network": "icmp"}]}`, []string{`invalid "network" "icmp"`}},
		{`{"rules": [{"action": "block", "network": "tcp,"}]}`, []string{`invalid "network"`}},
		{`{"rules": [{"name": "P", "action": "block", "protocol": ["ftp"]}]}`, []string{`rule 1 ("P")`, `invalid "protocol" entry "ftp"`}},
		{`{"rules": [{"action": "block", "ip": ["1.2.3"]}]}`, []string{`invalid "ip" entry "1.2.3"`}},
		{`{"rules": [{"action": "block", "ip": ["10.0.0.0/33"]}]}`, []string{`invalid "ip" entry "10.0.0.0/33"`}},
		{`{"rules": [{"action": "block", "ip": ["geosite:ru"]}]}`, []string{`"geosite:" entries go in "domain"`}},
		{`{"rules": [{"action": "block", "ip": ["geoip:"]}]}`, []string{"empty geoip category"}},
		{`{"rules": [{"action": "block", "ip": [""]}]}`, []string{`invalid "ip" entry ""`, "empty entry"}},
		{`{"rules": [{"action": "block", "domain": ["ok.com", ""]}]}`, []string{`invalid "domain" entry ""`, "empty entry"}},
		{`{"rules": [{"action": "block", "domain": ["geoip:ru"]}]}`, []string{`"geoip:" entries go in "ip"`}},
		{`{"rules": [{"action": "block", "domain": ["1.2.3.4"]}]}`, []string{`go in "ip"`}},
		{`{"rules": [{"action": "block", "domain": ["regexp:("]}]}`, []string{"invalid regular expression"}},
		{`{"rules": [{"action": "block", "domain": ["domain:"]}]}`, []string{`nothing after "domain:"`}},
		{`{"rules": [{"action": "block", "domain": ["geosite:"]}]}`, []string{`nothing after "geosite:"`}},
		{`{"rules": [{"action": "block", "domain": ["ext:geosite.dat"]}]}`, []string{`want "ext:<file>:<category>"`}},
		{`{"rules": [{"action": "block", "domain": ["ext:../x.dat:ru"]}]}`, []string{"bare file name"}},
		{`{"rules": [{"action": "block", "domain": "example.com"}]}`, []string{`"domain" must be a list of strings`}},
		{`{"rules": [{"action": "block", "domain": ["x.com"], "enabled": "yes"}]}`, []string{`"enabled" must be true or false`}},
		{`{"rules": {}}`, []string{`"rules" must be a list`}},
		{`{"rules": [`, []string{"unexpected EOF"}},
		{`{"rules": []} {}`, []string{"unexpected data"}},
		{`[]`, []string{"must be a JSON object"}},
	} {
		_, err := parseRoutingConfig([]byte(tc.src))
		if err == nil {
			t.Errorf("%s: no error", tc.src)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error %q, want it to contain %q", tc.src, err, w)
			}
		}
	}
}

// ruleView is the part of a built rule these tests compare.
type ruleView struct {
	Out, Balancer, Tag string
	Domain, IP         []string
	Port, Network      string
	Protocol           []string
	Inbound            []string
}

func viewRules(t *testing.T, rules []any) []ruleView {
	t.Helper()
	raw, _ := json.Marshal(rules)
	var list []map[string]any
	json.Unmarshal(raw, &list)
	strs := func(v any) []string {
		var out []string
		for _, s := range asList(v) {
			out = append(out, s.(string))
		}
		return out
	}
	var got []ruleView
	for _, m := range list {
		v := ruleView{Domain: strs(m["domain"]), IP: strs(m["ip"]), Protocol: strs(m["protocol"]), Inbound: strs(m["inboundTag"])}
		v.Out, _ = m["outboundTag"].(string)
		v.Balancer, _ = m["balancerTag"].(string)
		v.Tag, _ = m["ruleTag"].(string)
		v.Port, _ = m["port"].(string)
		v.Network, _ = m["network"].(string)
		got = append(got, v)
	}
	return got
}

func listTags(outbounds []any) []string {
	var tags []string
	for _, o := range outbounds {
		tags = append(tags, o.(map[string]any)["tag"].(string))
	}
	return tags
}

var toProxy = map[string]any{"outboundTag": "proxy"}

func TestBuildRoutingOrderAndSplit(t *testing.T) {
	c := mustRouting(t, `{"rules": [
		{"action": "block", "network": "udp", "port": "443"},
		{"action": "direct", "protocol": ["bittorrent"]},
		{"action": "proxy", "domain": ["domain:a.com"], "ip": ["1.1.1.1"], "port": "443,8443", "network": "tcp", "protocol": ["tls"]},
		{"action": "direct", "domain": ["geosite:ru"]},
		{"action": "block", "ip": ["geoip:bad"]}
	]}`)
	b := buildRoutingFile(c, defaultGeoTags, toProxy, "")
	want := []ruleView{
		{Out: "block-out", Port: "443", Network: "udp"},
		{Out: "bypass-out", Protocol: []string{"bittorrent"}},
		{Out: "proxy", Domain: []string{"domain:a.com"}, Port: "443,8443", Network: "tcp", Protocol: []string{"tls"}},
		{Out: "proxy", IP: []string{"1.1.1.1"}, Port: "443,8443", Network: "tcp", Protocol: []string{"tls"}},
		{Out: "bypass-out", Domain: []string{"geosite:ru"}},
		{Out: "block-out", IP: []string{"geoip:bad"}},
	}
	if got := viewRules(t, b.rules); !reflect.DeepEqual(got, want) {
		t.Errorf("rules =\n%+v\nwant\n%+v", got, want)
	}
	if got := viewRules(t, []any{b.final}); !reflect.DeepEqual(got, []ruleView{{Out: "proxy", Network: "tcp,udp"}}) {
		t.Errorf("final = %+v", got)
	}
	if b.domainStrategy != "IPIfNonMatch" {
		t.Errorf("domainStrategy = %q", b.domainStrategy)
	}
	if b.dnsTag != "" {
		t.Errorf("dnsTag = %q with default proxy", b.dnsTag)
	}
	if got := listTags(b.outbounds); !reflect.DeepEqual(got, []string{"block-out", "bypass-out"}) {
		t.Errorf("outbounds = %v", got)
	}
}

func TestBuildRoutingOutboundsOnlyWhenNeeded(t *testing.T) {
	for _, tc := range []struct {
		src, dpiSocks string
		want          []string
	}{
		{`{"rules": [{"action": "proxy", "port": "22"}]}`, "", nil},
		{`{"rules": [{"action": "direct", "port": "22"}]}`, "", []string{"bypass-out"}},
		{`{"rules": [{"action": "block", "port": "22"}]}`, "", []string{"block-out"}},
		{`{"default": "direct", "rules": []}`, "", []string{"bypass-out"}},
		{`{"rules": [{"action": "dpi"}]}`, "", nil},
		{`{"rules": [{"action": "dpi"}]}`, "127.0.0.1:1082", []string{"block-out", dpiOutboundTag}},
		// A tcp-only dpi rule has no QUIC copy, so no block-out.
		{`{"rules": [{"action": "dpi", "network": "tcp"}]}`, "127.0.0.1:1082", []string{dpiOutboundTag}},
	} {
		b := buildRoutingFile(mustRouting(t, tc.src), defaultGeoTags, toProxy, tc.dpiSocks)
		if got := listTags(b.outbounds); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: outbounds %v, want %v", tc.src, got, tc.want)
		}
	}
}

func TestBuildRoutingDomainStrategy(t *testing.T) {
	for src, want := range map[string]string{
		`{"rules": []}`: "AsIs",
		`{"rules": [{"action": "direct", "domain": ["geosite:ru"], "port": "1"}]}`: "AsIs",
		`{"rules": [{"action": "direct", "ip": ["geoip:ru"]}]}`:                    "IPIfNonMatch",
		`{"rules": [{"action": "dpi", "ip": ["1.2.3.4"]}]}`:                        "AsIs", // skipped without -dpi-socks
	} {
		if got := buildRoutingFile(mustRouting(t, src), defaultGeoTags, toProxy, "").domainStrategy; got != want {
			t.Errorf("%s: %q, want %q", src, got, want)
		}
	}
}

func TestBuildRoutingDefaultDirect(t *testing.T) {
	for _, proxy := range []map[string]any{toProxy, {"balancerTag": "balancer"}} {
		b := buildRoutingFile(mustRouting(t, `{"default": "direct", "rules": [{"action": "proxy", "domain": ["geosite:google"]}]}`), defaultGeoTags, proxy, "")
		pin := ruleView{Inbound: []string{routingDNSTag}}
		user := ruleView{Domain: []string{"geosite:google"}}
		pin.Out, _ = proxy["outboundTag"].(string)
		pin.Balancer, _ = proxy["balancerTag"].(string)
		user.Out, user.Balancer = pin.Out, pin.Balancer
		if got := viewRules(t, b.rules); !reflect.DeepEqual(got, []ruleView{pin, user}) {
			t.Errorf("%v: rules %+v", proxy, got)
		}
		if got := viewRules(t, []any{b.final}); !reflect.DeepEqual(got, []ruleView{{Out: "bypass-out", Network: "tcp,udp"}}) {
			t.Errorf("%v: final %+v", proxy, got)
		}
		if b.dnsTag != routingDNSTag {
			t.Errorf("dnsTag = %q", b.dnsTag)
		}
	}
}

func TestBuildRoutingDPI(t *testing.T) {
	c := mustRouting(t, `{"rules": [
		{"action": "dpi", "domain": ["domain:youtube.com"], "ip": ["1.2.3.0/24"]},
		{"action": "direct", "domain": ["geosite:ru"]},
		{"action": "dpi"},
		{"action": "dpi", "domain": ["domain:x.com"], "network": "tcp"},
		{"action": "dpi", "domain": ["domain:y.com"], "port": "80"},
		{"action": "dpi", "ip": ["5.6.7.8"], "port": "400-500", "network": "tcp,udp", "protocol": ["quic"]}
	]}`)
	b := buildRoutingFile(c, defaultGeoTags, toProxy, "127.0.0.1:1082")
	defaultDomains, _ := parseRouteSpec(defaultRouteDPI)
	want := []ruleView{
		{Out: "block-out", Tag: "dpi-route-1-quic", Domain: []string{"domain:youtube.com"}, Port: "443", Network: "udp"},
		{Out: "block-out", Tag: "dpi-route-1-ip-quic", IP: []string{"1.2.3.0/24"}, Port: "443", Network: "udp"},
		{Out: dpiOutboundTag, Tag: "dpi-route-1", Domain: []string{"domain:youtube.com"}},
		{Out: dpiOutboundTag, Tag: "dpi-route-1-ip", IP: []string{"1.2.3.0/24"}},
		{Out: "bypass-out", Domain: []string{"geosite:ru"}},
		{Out: "block-out", Tag: "dpi-route-3-quic", Domain: defaultDomains, Port: "443", Network: "udp"},
		{Out: dpiOutboundTag, Tag: "dpi-route-3", Domain: defaultDomains},
		// tcp only, and a port list without 443: no QUIC copy.
		{Out: dpiOutboundTag, Tag: "dpi-route-4", Domain: []string{"domain:x.com"}, Network: "tcp"},
		{Out: dpiOutboundTag, Tag: "dpi-route-5", Domain: []string{"domain:y.com"}, Port: "80"},
		// The copy keeps the other conditions and narrows port and network.
		{Out: "block-out", Tag: "dpi-route-6-ip-quic", IP: []string{"5.6.7.8"}, Port: "443", Network: "udp", Protocol: []string{"quic"}},
		{Out: dpiOutboundTag, Tag: "dpi-route-6-ip", IP: []string{"5.6.7.8"}, Port: "400-500", Network: "tcp,udp", Protocol: []string{"quic"}},
	}
	got := viewRules(t, b.rules)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rules =\n%+v\nwant\n%+v", got, want)
	}
	seen := map[string]bool{}
	for _, r := range got {
		if r.Tag == "" {
			continue
		}
		if seen[r.Tag] {
			t.Errorf("duplicate ruleTag %q", r.Tag)
		}
		seen[r.Tag] = true
		if !isDPIRuleTag(r.Tag) {
			t.Errorf("ruleTag %q not recognised by isDPIRuleTag", r.Tag)
		}
	}
	if got := routingDPILabel(c); got != `-routing rule 1, rule 3: YouTube, Discord (built-in list), rule 4, rule 5, rule 6` {
		t.Errorf("label = %q", got)
	}

	// Without -dpi-socks the dpi rules are skipped.
	b = buildRoutingFile(c, defaultGeoTags, toProxy, "")
	if got := viewRules(t, b.rules); !reflect.DeepEqual(got, []ruleView{{Out: "bypass-out", Domain: []string{"geosite:ru"}}}) {
		t.Errorf("without -dpi-socks: %+v", got)
	}
	if routingDPILabel(mustRouting(t, `{"rules": [{"action": "dpi", "enabled": false}]}`)) != "" {
		t.Error("label for a disabled dpi rule")
	}
}

func TestIsDPIRuleTag(t *testing.T) {
	for _, tag := range []string{dpiRuleTag, dpiQUICRuleTag, dpiIPRuleTag, dpiQUICIPRuleTag, "dpi-route-1", "dpi-route-12-ip", "dpi-route-3-quic", "dpi-route-3-ip-quic"} {
		if !isDPIRuleTag(tag) {
			t.Errorf("%q not a DPI rule tag", tag)
		}
	}
	for _, tag := range []string{"", "dpi", "dpi-routes", "my-dpi-route", "dpi-out"} {
		if isDPIRuleTag(tag) {
			t.Errorf("%q is a DPI rule tag", tag)
		}
	}
}

// Test keys, not real ones.
var (
	testWGIface = &WireGuardInterfaceConfig{PrivateKey: "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=", Address: []string{"10.0.0.2/32"}}
	testWGPeer  = &WireGuardPeerConfig{PublicKey: "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=", Endpoint: "203.0.113.7:51820"}
)

// routingMode is one way main builds a config.
type routingMode struct {
	name  string
	dual  bool // the tunnel's traffic goes to the balancer
	build func(t *testing.T, route routeSpec) []byte
}

func routingModes() []routingMode {
	link := func(t *testing.T) *ProxyConfig {
		cfg, err := parseProxyLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?security=tls&type=tcp&encryption=none&sni=example.com")
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	xray := func(t *testing.T, cfgs []*ProxyConfig, localSocks5 string, chain, chainDual bool, route routeSpec) []byte {
		t.Helper()
		raw, err := buildXrayConfig(cfgs, localSocks5, "", "", "127.0.0.1:1080", "127.0.0.1:1088", []string{"8.8.8.8"}, "", false, 30, 0, "", "",
			route, "http://x/", false, chain, chainDual, nil)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return []routingMode{
		{"link", false, func(t *testing.T, r routeSpec) []byte { return xray(t, []*ProxyConfig{link(t)}, "", false, false, r) }},
		{"link+direct-address", true, func(t *testing.T, r routeSpec) []byte {
			direct := link(t)
			direct.Address = "203.0.113.9"
			return xray(t, []*ProxyConfig{link(t), direct}, "", false, false, r)
		}},
		{"link+local-socks5+direct-address", true, func(t *testing.T, r routeSpec) []byte {
			return xray(t, []*ProxyConfig{link(t)}, "127.0.0.1:1081", false, false, r)
		}},
		{"socks5-chain", false, func(t *testing.T, r routeSpec) []byte {
			return xray(t, []*ProxyConfig{link(t)}, "127.0.0.1:1081", true, false, r)
		}},
		{"socks5-chain+direct-address", true, func(t *testing.T, r routeSpec) []byte {
			return xray(t, []*ProxyConfig{link(t)}, "127.0.0.1:1081", true, true, r)
		}},
		{"local-socks5", false, func(t *testing.T, r routeSpec) []byte {
			raw, err := buildSocks5XrayConfig("127.0.0.1:1081", "", "", "127.0.0.1:1080", "", []string{"8.8.8.8"}, "", false, "", "", r, false)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}},
		{"wg", false, func(t *testing.T, r routeSpec) []byte {
			raw, err := buildWireGuardXrayConfig(testWGIface, testWGPeer, "127.0.0.1:1080", "", []string{"8.8.8.8"}, "", false, "", "", r, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}},
	}
}

// loadInXray runs jsonConfig through the geo filter and loads it the way main does (no Start).
func loadInXray(t *testing.T, jsonConfig []byte) (*core.Config, *core.Instance, []byte) {
	t.Helper()
	filtered, _, err := applyGeoFilter(jsonConfig, geoFileCodes)
	if err != nil {
		t.Fatal(err)
	}
	config, err := serial.LoadJSONConfig(strings.NewReader(string(filtered)))
	if err != nil {
		t.Fatalf("Xray rejects the config: %v\n%s", err, filtered)
	}
	server, err := core.New(config)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	return config, server, filtered
}

func decodeConfig(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

const allActionsRouting = `{"default": %q, "rules": [
	{"name": "QUIC", "action": "block", "network": "udp", "port": "443"},
	{"action": "direct", "protocol": ["bittorrent"]},
	{"action": "direct", "domain": ["geosite:ru", "domain:example.ru"], "ip": ["geoip:ru", "geoip:private", "10.0.0.0/8"]},
	{"action": "proxy", "domain": ["geosite:category-ads-all"], "port": "443"},
	{"action": "dpi", "domain": ["domain:youtube.com"]},
	{"action": "dpi"}
]}`

func TestRoutingEveryModeLoads(t *testing.T) {
	setupGeo(t)
	for _, mode := range routingModes() {
		for _, def := range []string{"proxy", "direct"} {
			name := mode.name + "/default-" + def
			rc := mustRouting(t, strings.Replace(allActionsRouting, "%q", `"`+def+`"`, 1))
			raw := mode.build(t, routeSpec{dpiSocks: "127.0.0.1:1082", file: rc})
			config, _, filtered := loadInXray(t, raw)
			c := decodeConfig(t, filtered)
			routing := c["routing"].(map[string]any)
			rules := viewRules(t, routing["rules"].([]any))

			// The tunnel's target in this mode.
			type target struct{ out, balancer string }
			proxy := target{out: "proxy"}
			if mode.dual {
				proxy = target{balancer: "balancer"}
			}
			at := func(i int) target { return target{rules[i].Out, rules[i].Balancer} }

			// DNS hijack first, then (with default direct) the DNS pin.
			if rules[0].Out != "dns-out" {
				t.Errorf("%s: first rule %+v", name, rules[0])
			}
			i := 1
			dnsTag, _ := c["dns"].(map[string]any)["tag"].(string)
			if def == "direct" {
				if at(1) != proxy || !reflect.DeepEqual(rules[1].Inbound, []string{routingDNSTag}) || dnsTag != routingDNSTag {
					t.Errorf("%s: DNS pin %+v, dns.tag %q", name, rules[1], dnsTag)
				}
				i = 2
			} else if dnsTag != "" {
				t.Errorf("%s: dns.tag %q with default proxy", name, dnsTag)
			}
			// The "proxy" rule: after block, bittorrent, and the two halves of rule 3.
			if got := at(i + 4); got != proxy || rules[i+4].Port != "443" {
				t.Errorf("%s: proxy rule %+v, want target %+v", name, rules[i+4], proxy)
			}
			final := rules[len(rules)-1]
			wantFinal := proxy
			if def == "direct" {
				wantFinal = target{out: "bypass-out"}
			}
			if at(len(rules)-1) != wantFinal || final.Network != "tcp,udp" {
				t.Errorf("%s: final %+v", name, final)
			}
			if routing["domainStrategy"] != "IPIfNonMatch" {
				t.Errorf("%s: domainStrategy %v", name, routing["domainStrategy"])
			}
			// Dual route keeps its balancer and observatory with either default.
			if _, ok := c["burstObservatory"]; ok != mode.dual {
				t.Errorf("%s: burstObservatory present = %v", name, ok)
			}
			if bal := routing["balancers"]; (bal != nil) != mode.dual {
				t.Errorf("%s: balancers = %v", name, bal)
			}
			for _, tag := range []string{"block-out", "bypass-out", dpiOutboundTag} {
				if !slices.Contains(listTags(c["outbounds"].([]any)), tag) {
					t.Errorf("%s: no %s outbound", name, tag)
				}
			}

			// The DPI switch removes the DPI rules of both dpi entries and puts them back.
			on, off := loadAndSwitchDPI(t, filtered)
			if len(on.Rule)-len(off.Rule) != 4 { // two rules, each with its QUIC copy
				t.Errorf("%s: DPI switch: %d rules on, %d off", name, len(on.Rule), len(off.Rule))
			}
			for _, r := range off.Rule {
				if isDPIRuleTag(r.RuleTag) {
					t.Errorf("%s: DPI rule %q left with the route off", name, r.RuleTag)
				}
			}
			if def == "direct" {
				if dc := dnsAppConfig(t, config); dc == nil || dc.Tag != routingDNSTag {
					t.Errorf("%s: Xray's DNS config tag not %q", name, routingDNSTag)
				}
			}
		}
	}
}

func dnsAppConfig(t *testing.T, config *core.Config) *xdns.Config {
	t.Helper()
	for _, app := range config.App {
		inst, err := app.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if dc, ok := inst.(*xdns.Config); ok {
			return dc
		}
	}
	return nil
}

func TestRoutingEmptyMatchesNoRouting(t *testing.T) {
	for _, mode := range routingModes() {
		without := mode.build(t, routeSpec{})
		with := mode.build(t, routeSpec{file: mustRouting(t, `{"default": "proxy", "rules": []}`)})
		if !bytes.Equal(without, with) {
			t.Errorf("%s: empty -routing differs from none:\n%s\n---\n%s", mode.name, without, with)
		}
		// So do rules that are all disabled, and dpi rules without -dpi-socks.
		with = mode.build(t, routeSpec{file: mustRouting(t, `{"rules": [{"action": "block", "port": "1", "enabled": false}, {"action": "dpi"}]}`)})
		if !bytes.Equal(without, with) {
			t.Errorf("%s: disabled/skipped rules change the config", mode.name)
		}
	}
}

// pickRoute asks Xray's router where a connection goes.
func pickRoute(t *testing.T, r routing.Router, inbound string, network xnet.Network, host string, port int, protocol string) string {
	t.Helper()
	route, err := r.PickRoute(&routingsession.Context{
		Inbound:  &session.Inbound{Tag: inbound},
		Outbound: &session.Outbound{Target: xnet.Destination{Network: network, Address: xnet.ParseAddress(host), Port: xnet.Port(port)}},
		Content:  &session.Content{Protocol: protocol},
	})
	if err != nil {
		t.Fatalf("PickRoute %s %v %s:%d: %v", inbound, network, host, port, err)
	}
	return route.GetOutboundTag()
}

// TestRoutingXrayRouter checks the AND/OR semantics and the protocol conditions against Xray's own
// router, with the protocol names its sniffers report (http1, tls, quic, bittorrent).
func TestRoutingXrayRouter(t *testing.T) {
	setupGeo(t)
	rc := mustRouting(t, `{"rules": [
		{"action": "block", "network": "udp", "port": "443"},
		{"action": "direct", "protocol": ["bittorrent"]},
		{"action": "block", "protocol": ["http"], "port": "8080"},
		{"action": "direct", "domain": ["domain:example.ru"], "ip": ["10.0.0.0/8"], "network": "tcp"},
		{"action": "direct", "protocol": ["quic", "tls"], "port": "9443"}
	]}`)
	_, server, _ := loadInXray(t, routingModes()[0].build(t, routeSpec{file: rc}))
	r := server.GetFeature(routing.RouterType()).(routing.Router)
	tcp, udp := xnet.Network_TCP, xnet.Network_UDP
	for _, tc := range []struct {
		network  xnet.Network
		host     string
		port     int
		protocol string
		want     string
	}{
		{udp, "203.0.113.1", 443, "quic", "block-out"},
		{tcp, "203.0.113.1", 443, "tls", "proxy"}, // network AND port
		{udp, "203.0.113.1", 6881, "bittorrent", "bypass-out"},
		{tcp, "203.0.113.1", 51413, "bittorrent", "bypass-out"},
		{tcp, "203.0.113.1", 8080, "http1", "block-out"}, // "http" matches http1 and http2
		{tcp, "203.0.113.1", 8080, "tls", "proxy"},       // protocol AND port
		{tcp, "203.0.113.1", 80, "http1", "proxy"},
		{tcp, "www.example.ru", 443, "tls", "bypass-out"}, // domain half
		{tcp, "10.1.2.3", 22, "", "bypass-out"},           // ip half
		{udp, "10.1.2.3", 53000, "", "proxy"},             // both halves keep network tcp
		{udp, "203.0.113.1", 9443, "quic", "bypass-out"},  // protocol values ORed
		{tcp, "203.0.113.1", 9443, "tls", "bypass-out"},
		{tcp, "203.0.113.1", 9443, "", "proxy"},
	} {
		if got := pickRoute(t, r, "socks-in", tc.network, tc.host, tc.port, tc.protocol); got != tc.want {
			t.Errorf("%v %s:%d %q: %s, want %s", tc.network, tc.host, tc.port, tc.protocol, got, tc.want)
		}
	}
}

// TestRoutingDNSDefaultDirect: Xray's own DNS queries carry dns.tag as their inbound tag, or a
// random "xray.system.<uuid>" without one. Without -routing they reach the final rule and go
// through the tunnel; with "default": "direct" the final rule is bypass-out, so dns.tag and the
// pin rule keep them in the tunnel.
func TestRoutingDNSDefaultDirect(t *testing.T) {
	setupGeo(t)
	rc := mustRouting(t, `{"default": "direct", "rules": [{"action": "direct", "port": "53"}, {"action": "proxy", "domain": ["domain:google.com"]}]}`)
	for _, mode := range routingModes() {
		if mode.dual {
			continue // the balancer picks among its outbounds, checked in TestRoutingEveryModeLoads
		}
		config, server, _ := loadInXray(t, mode.build(t, routeSpec{file: rc}))
		r := server.GetFeature(routing.RouterType()).(routing.Router)
		if got := pickRoute(t, r, routingDNSTag, xnet.Network_UDP, "8.8.8.8", 53, ""); got != "proxy" {
			t.Errorf("%s: DNS module query goes to %s, want proxy", mode.name, got)
		}
		if got := pickRoute(t, r, routingDNSTag, xnet.Network_TCP, "8.8.8.8", 53, ""); got != "proxy" {
			t.Errorf("%s: DNS module TCP query goes to %s, want proxy", mode.name, got)
		}
		// What an untagged DNS module's query would get here: out directly.
		if got := pickRoute(t, r, "xray.system.00000000-0000-0000-0000-000000000000", xnet.Network_UDP, "8.8.8.8", 53, ""); got != "bypass-out" {
			t.Errorf("%s: untagged query goes to %s", mode.name, got)
		}
		// The app's own DNS through the SOCKS5 proxy is still answered by Xray.
		if got := pickRoute(t, r, "socks-in", xnet.Network_UDP, "10.0.0.1", 53, ""); got != "dns-out" {
			t.Errorf("%s: socks-in DNS goes to %s", mode.name, got)
		}
		if got := pickRoute(t, r, "socks-in", xnet.Network_TCP, "203.0.113.1", 443, "tls"); got != "bypass-out" {
			t.Errorf("%s: unmatched traffic goes to %s", mode.name, got)
		}
		if dc := dnsAppConfig(t, config); dc == nil || dc.Tag != routingDNSTag {
			t.Errorf("%s: dns.tag not loaded", mode.name)
		}
	}

	// Without -routing, an untagged query reaches the final rule: the tunnel.
	_, server, _ := loadInXray(t, routingModes()[0].build(t, routeSpec{}))
	r := server.GetFeature(routing.RouterType()).(routing.Router)
	if got := pickRoute(t, r, "xray.system.00000000-0000-0000-0000-000000000000", xnet.Network_UDP, "8.8.8.8", 53, ""); got != "proxy" {
		t.Errorf("without -routing: DNS module query goes to %s", got)
	}
}

func TestRoutingGeoFilterRemovesEmptiedRules(t *testing.T) {
	setupGeo(t) // geosite: RU, CATEGORY-ADS-ALL; geoip: RU, PRIVATE
	rc := mustRouting(t, `{"rules": [
		{"name": "only missing", "action": "block", "domain": ["geosite:missing"], "port": "443"},
		{"action": "block", "domain": ["geosite:missing"], "ip": ["geoip:ru"], "port": "443"},
		{"action": "direct", "domain": ["geosite:missing", "domain:x.com"], "ip": ["geoip:nope"], "network": "tcp"},
		{"action": "dpi", "domain": ["geosite:missing"], "ip": ["geoip:private"]},
		{"action": "proxy", "port": "22"}
	]}`)
	raw := routingModes()[0].build(t, routeSpec{dpiSocks: "127.0.0.1:1082", file: rc})
	filtered, report, err := applyGeoFilter(raw, geoFileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := report.appLine(), "geo: missing geoip:nope,geosite:missing"; got != want {
		t.Errorf("app line %q, want %q", got, want)
	}
	rules := viewRules(t, decodeConfig(t, filtered)["routing"].(map[string]any)["rules"].([]any))
	want := []ruleView{
		{Out: "dns-out", Port: "", Network: "udp", Inbound: []string{"socks-in"}},
		// Rule 1 is gone entirely: not left as "all of 443 blocked".
		{Out: "block-out", IP: []string{"geoip:ru"}, Port: "443"},
		{Out: "bypass-out", Domain: []string{"domain:x.com"}, Network: "tcp"},
		{Out: "block-out", Tag: "dpi-route-4-ip-quic", IP: []string{"geoip:private"}, Port: "443", Network: "udp"},
		{Out: dpiOutboundTag, Tag: "dpi-route-4-ip", IP: []string{"geoip:private"}},
		{Out: "proxy", Port: "22"},
		{Out: "proxy", Network: "tcp,udp"},
	}
	if !reflect.DeepEqual(rules, want) {
		t.Errorf("rules =\n%+v\nwant\n%+v", rules, want)
	}
	for _, r := range rules {
		if r.Out == "block-out" && len(r.Domain) == 0 && len(r.IP) == 0 {
			t.Errorf("a block rule matching by port alone is left: %+v", r)
		}
	}
	for _, w := range report.warnings() {
		if !strings.HasPrefix(w, "geo: ") {
			t.Errorf("warning %q", w)
		}
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(filtered)); err != nil {
		t.Fatalf("Xray rejects the filtered config: %v", err)
	}
}

func TestLoadRoutingFlag(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "routing.json")
	os.WriteFile(good, []byte(exampleRouting), 0o644)
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"rules": [{"name": "X", "action": "block"}]}`), 0o644)

	if c, notes, err := loadRoutingFlag("", false, "geosite:ru", "", ""); c != nil || notes != nil || err != nil {
		t.Errorf("without -routing: %v %v %v", c, notes, err)
	}
	c, notes, err := loadRoutingFlag(good, false, "", "", "")
	if err != nil || c == nil || len(c.rules) != 4 {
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

// The DPI switch still handles the -route-dpi rules (fixed tags under the same prefix).
func TestRouteDPIFlagSwitchEveryMode(t *testing.T) {
	for _, mode := range routingModes() {
		raw := mode.build(t, routeSpec{dpiSocks: "127.0.0.1:1082", dpi: "domain:youtube.com,1.2.3.4"})
		on, off := loadAndSwitchDPI(t, raw)
		var tags []string
		for _, r := range on.Rule {
			if isDPIRuleTag(r.RuleTag) {
				tags = append(tags, r.RuleTag)
			}
		}
		if want := []string{dpiQUICRuleTag, dpiQUICIPRuleTag, dpiRuleTag, dpiIPRuleTag}; !reflect.DeepEqual(tags, want) {
			t.Errorf("%s: DPI rules %v, want %v", mode.name, tags, want)
		}
		if len(on.Rule)-len(off.Rule) != 4 {
			t.Errorf("%s: DPI switch: %d rules on, %d off", mode.name, len(on.Rule), len(off.Rule))
		}
	}
}
