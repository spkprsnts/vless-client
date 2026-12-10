package xrayconf

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"

	"vless-client/internal/testutil"
)

func mustResolve(t *testing.T, doh, ip string) *ServerResolve {
	t.Helper()
	r, err := ParseServerResolve(doh, ip)
	if err != nil || r == nil {
		t.Fatalf("parseServerResolve(%q, %q) = %v, %v", doh, ip, r, err)
	}
	return r
}

func TestParseServerResolve(t *testing.T) {
	if r, err := ParseServerResolve("  ", "77.88.8.8"); r != nil || err != nil {
		t.Errorf("empty URL: %v, %v; want off", r, err)
	}
	valid := map[string]struct{ doh, ip, describe string }{
		"plain":   {"https://common.dot.dns.yandex.net/dns-query", "", "common.dot.dns.yandex.net"},
		"ip":      {"https://common.dot.dns.yandex.net/dns-query", "77.88.8.8", "common.dot.dns.yandex.net via 77.88.8.8:443"},
		"port":    {"HTTPS://dns.example.com:8443/q", " 1.1.1.1 ", "dns.example.com:8443 via 1.1.1.1:8443"},
		"ipv6":    {"https://dns.example.com/dns-query", "[2001:db8::1]", "dns.example.com via [2001:db8::1]:443"},
		"ipInURL": {"https://1.1.1.1/dns-query", "", "1.1.1.1"},
	}
	for name, c := range valid {
		r := mustResolve(t, c.doh, c.ip)
		if got := r.describe(); got != c.describe {
			t.Errorf("%s: describe = %q, want %q", name, got, c.describe)
		}
	}
	invalid := map[string]struct{ doh, ip, msg string }{
		"http":      {"http://dns.example.com/dns-query", "", "-server-resolve-doh"},
		"noScheme":  {"dns.example.com/dns-query", "", "-server-resolve-doh"},
		"noHost":    {"https:///dns-query", "", "-server-resolve-doh"},
		"userinfo":  {"https://u:p@dns.example.com/dns-query", "", "-server-resolve-doh"},
		"badPort":   {"https://dns.example.com:0/dns-query", "", "-server-resolve-doh"},
		"garbage":   {"https://dns example.com/", "", "-server-resolve-doh"},
		"badIP":     {"https://dns.example.com/dns-query", "dns.example.com", "-server-resolve-ip"},
		"zeroIP":    {"https://dns.example.com/dns-query", "0.0.0.0", "-server-resolve-ip"},
		"ipAndPort": {"https://dns.example.com/dns-query", "1.1.1.1:443", "-server-resolve-ip"},
	}
	for name, c := range invalid {
		r, err := ParseServerResolve(c.doh, c.ip)
		if err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: %v, %v; want an error naming %s", name, r, err, c.msg)
		}
	}
}

func TestServerResolveStrategy(t *testing.T) {
	for in, want := range map[string]string{"": "UseIPv4v6", "UseIP": "UseIPv4v6", "UseIPv4": "UseIPv4", "UseIPv6": "UseIPv6"} {
		if got := ServerResolveStrategy(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// linkConfig builds the -link mode config for link the way main does, with -dns 8.8.8.8, and
// returns it decoded. It also checks that Xray loads it.
func linkConfig(t *testing.T, link string, chainedOnly bool, o DirectDialOptions) map[string]any {
	t.Helper()
	cfg, err := ParseProxyLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Params["sni"] == "" {
		cfg.Params["sni"] = cfg.Address
	}
	cfgs := []*ProxyConfig{cfg}
	ApplyDirectDialOptions(cfgs, chainedOnly, o)
	localSocks5 := ""
	if chainedOnly {
		localSocks5 = "127.0.0.1:1081"
	}
	raw, err := BuildXrayConfig(cfgs, localSocks5, "", "", "127.0.0.1:1080", "", []string{"8.8.8.8"}, o.QueryStrategy, false, 30, 0, "", "",
		RouteSpec{}, "http://x/", false, chainedOnly, false, o.Resolve)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serial.LoadJSONConfig(strings.NewReader(string(raw))); err != nil {
		t.Fatalf("Xray rejects the config: %v\n%s", err, raw)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// outboundByTag returns the outbound tagged tag in a decoded config.
func outboundByTag(t *testing.T, xcfg map[string]any, tag string) map[string]any {
	t.Helper()
	for _, o := range xcfg["outbounds"].([]any) {
		if ob := o.(map[string]any); ob["tag"] == tag {
			return ob
		}
	}
	t.Fatalf("no outbound %q", tag)
	return nil
}

const resolveTestLink = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?security=reality&sni=www.microsoft.com&pbk=Y8Wq7JqyZ7gQ1xZy9XoQ3hR1n0bJw0mFQ8TQyVb5yGk&sid=ab&fp=chrome&type=tcp&encryption=none"

func TestServerResolveConfig(t *testing.T) {
	without := linkConfig(t, resolveTestLink, false, DirectDialOptions{})
	with := linkConfig(t, resolveTestLink, false, DirectDialOptions{Resolve: mustResolve(t, "https://common.dot.dns.yandex.net/dns-query", "")})

	proxyWithout, proxyWith := outboundByTag(t, without, "proxy"), outboundByTag(t, with, "proxy")
	if v := testutil.Dig(proxyWithout, "streamSettings", "sockopt", "domainStrategy"); v != nil {
		t.Errorf("without the flag: domainStrategy = %v", v)
	}
	if v := testutil.Dig(proxyWith, "streamSettings", "sockopt", "domainStrategy"); v != "UseIPv4v6" {
		t.Errorf("domainStrategy = %v, want UseIPv4v6", v)
	}
	// The server address, REALITY serverName and everything else in the outbound stay as they are.
	if v := testutil.Dig(proxyWith, "settings", "vnext", 0, "address"); v != "vpn.example.com" {
		t.Errorf("server address = %v, want the domain", v)
	}
	if v := testutil.Dig(proxyWith, "streamSettings", "realitySettings", "serverName"); v != "www.microsoft.com" {
		t.Errorf("serverName = %v", v)
	}
	// It was the only sockopt field (no -tcp-user-timeout here).
	delete(testutil.Dig(proxyWith, "streamSettings").(map[string]any), "sockopt")
	if !reflect.DeepEqual(proxyWith, proxyWithout) {
		t.Errorf("the outbound changed beyond domainStrategy:\n%v\n%v", proxyWith, proxyWithout)
	}

	// DNS: the -dns servers stay first, the DoH one is added for the server's domain only.
	if got := testutil.Dig(without, "dns", "servers"); !reflect.DeepEqual(got, []any{"8.8.8.8"}) {
		t.Errorf("without the flag: servers = %v", got)
	}
	servers := testutil.Dig(with, "dns", "servers").([]any)
	if len(servers) != 2 || servers[0] != "8.8.8.8" {
		t.Fatalf("servers = %v", servers)
	}
	want := map[string]any{
		"address":      "https+local://common.dot.dns.yandex.net/dns-query",
		"domains":      []any{"full:vpn.example.com"},
		"skipFallback": true,
		"finalQuery":   true,
		"timeoutMs":    float64(serverResolveWarmupMs),
	}
	if !reflect.DeepEqual(servers[1], want) {
		t.Errorf("DoH server = %v, want %v", servers[1], want)
	}
	// No bootstrap IP: no extra outbound or rule.
	if a, b := len(with["outbounds"].([]any)), len(without["outbounds"].([]any)); a != b {
		t.Errorf("outbounds: %d with the flag, %d without", a, b)
	}
	if !reflect.DeepEqual(with["routing"], without["routing"]) {
		t.Errorf("routing changed: %v", with["routing"])
	}

	// -dns-query-strategy carries over.
	v4 := linkConfig(t, resolveTestLink, false, DirectDialOptions{QueryStrategy: "UseIPv4", Resolve: mustResolve(t, "https://dns.example.com/dns-query", "")})
	if v := testutil.Dig(outboundByTag(t, v4, "proxy"), "streamSettings", "sockopt", "domainStrategy"); v != "UseIPv4" {
		t.Errorf("UseIPv4: domainStrategy = %v", v)
	}
}

func TestServerResolveBootstrapIP(t *testing.T) {
	xcfg := linkConfig(t, resolveTestLink, false, DirectDialOptions{Resolve: mustResolve(t, "https://common.dot.dns.yandex.net/dns-query", "77.88.8.8")})
	servers := testutil.Dig(xcfg, "dns", "servers").([]any)
	doh := servers[len(servers)-1].(map[string]any)
	if doh["address"] != "https://common.dot.dns.yandex.net/dns-query" || doh["tag"] != serverResolveDNSTag {
		t.Errorf("DoH server = %v", doh)
	}
	out := outboundByTag(t, xcfg, serverResolveOutTag)
	if out["protocol"] != "freedom" || testutil.Dig(out, "settings", "redirect") != "77.88.8.8:443" {
		t.Errorf("bootstrap outbound = %v", out)
	}
	rule := testutil.Dig(xcfg, "routing", "rules", 0)
	wantRule := map[string]any{"type": "field", "inboundTag": []any{serverResolveDNSTag}, "outboundTag": serverResolveOutTag}
	if !reflect.DeepEqual(rule, wantRule) {
		t.Errorf("first rule = %v, want %v", rule, wantRule)
	}
}

func TestServerResolveNotApplied(t *testing.T) {
	r := mustResolve(t, "https://dns.example.com/dns-query", "")
	unchanged := func(name string, xcfg map[string]any) {
		t.Helper()
		if v := testutil.Dig(outboundByTag(t, xcfg, "proxy"), "streamSettings", "sockopt", "domainStrategy"); v != nil {
			t.Errorf("%s: domainStrategy = %v", name, v)
		}
		if got := testutil.Dig(xcfg, "dns", "servers"); len(got.([]any)) != 1 {
			t.Errorf("%s: servers = %v", name, got)
		}
	}
	// A server given by IP needs no lookup.
	unchanged("ip", linkConfig(t, "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.7:443?security=tls&sni=vpn.example.com&type=ws&host=cdn.example.com&encryption=none", false, DirectDialOptions{Resolve: r}))
	// -socks5-chain: the SOCKS5 proxy resolves the server address.
	cfg, _ := ParseProxyLink(resolveTestLink)
	if w := ApplyDirectDialOptions([]*ProxyConfig{cfg}, true, DirectDialOptions{Resolve: r}); cfg.ResolveStrategy != "" || len(w) != 1 || !strings.Contains(w[0], "-local-socks5") {
		t.Errorf("chain: strategy %q, warnings %q", cfg.ResolveStrategy, w)
	}
	unchanged("chain", linkConfig(t, resolveTestLink, true, DirectDialOptions{Resolve: r}))
	// The kernel's own local address (-local-address).
	local, _ := ParseProxyLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@localhost:443?security=tls&sni=vpn.example.com&encryption=none")
	if ApplyDirectDialOptions([]*ProxyConfig{local}, false, DirectDialOptions{Resolve: r}); local.ResolveStrategy != "" {
		t.Errorf("localhost: strategy %q", local.ResolveStrategy)
	}
}

// TestServerResolveDualRouteChain: with -socks5-chain -direct-address only the direct outbound
// resolves through DoH; the chained one leaves the address to the SOCKS5 proxy.
func TestServerResolveDualRouteChain(t *testing.T) {
	cfg, _ := ParseProxyLink(resolveTestLink)
	cfgs := []*ProxyConfig{cfg}
	ApplyDirectDialOptions(cfgs, false, DirectDialOptions{Resolve: mustResolve(t, "https://dns.example.com/dns-query", "")})
	raw, err := BuildXrayConfig(cfgs, "127.0.0.1:1081", "", "", "127.0.0.1:1080", "", []string{"8.8.8.8"}, "", false, 30, 0, "", "",
		RouteSpec{}, "http://x/", false, true, true, mustResolve(t, "https://dns.example.com/dns-query", ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serial.LoadJSONConfig(strings.NewReader(string(raw))); err != nil {
		t.Fatal(err)
	}
	var xcfg map[string]any
	json.Unmarshal(raw, &xcfg)
	if v := testutil.Dig(outboundByTag(t, xcfg, "direct"), "streamSettings", "sockopt", "domainStrategy"); v != "UseIPv4v6" {
		t.Errorf("direct: domainStrategy = %v", v)
	}
	local := outboundByTag(t, xcfg, "local")
	if v := testutil.Dig(local, "streamSettings", "sockopt", "domainStrategy"); v != nil {
		t.Errorf("local (chained): domainStrategy = %v", v)
	}
	if v := testutil.Dig(local, "streamSettings", "sockopt", "dialerProxy"); v != "socks5-chain-out" {
		t.Errorf("local: dialerProxy = %v", v)
	}
}
