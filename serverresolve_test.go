package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/infra/conf/serial"
)

func mustResolve(t *testing.T, doh, ip string) *serverResolve {
	t.Helper()
	r, err := parseServerResolve(doh, ip)
	if err != nil || r == nil {
		t.Fatalf("parseServerResolve(%q, %q) = %v, %v", doh, ip, r, err)
	}
	return r
}

func TestParseServerResolve(t *testing.T) {
	if r, err := parseServerResolve("  ", "77.88.8.8"); r != nil || err != nil {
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
		r, err := parseServerResolve(c.doh, c.ip)
		if err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: %v, %v; want an error naming %s", name, r, err, c.msg)
		}
	}
}

func TestServerResolveStrategy(t *testing.T) {
	for in, want := range map[string]string{"": "UseIPv4v6", "UseIP": "UseIPv4v6", "UseIPv4": "UseIPv4", "UseIPv6": "UseIPv6"} {
		if got := serverResolveStrategy(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// linkConfig builds the -link mode config for link the way main does, with -dns 8.8.8.8, and
// returns it decoded. It also checks that Xray loads it.
func linkConfig(t *testing.T, link string, chainedOnly bool, o directDialOptions) map[string]any {
	t.Helper()
	cfg, err := parseProxyLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Params["sni"] == "" {
		cfg.Params["sni"] = cfg.Address
	}
	cfgs := []*ProxyConfig{cfg}
	applyDirectDialOptions(cfgs, chainedOnly, o)
	localSocks5 := ""
	if chainedOnly {
		localSocks5 = "127.0.0.1:1081"
	}
	raw, err := buildXrayConfig(cfgs, localSocks5, "", "", "127.0.0.1:1080", "", []string{"8.8.8.8"}, o.queryStrategy, false, 30, 0, "", "",
		routeSpec{}, "http://x/", false, chainedOnly, false, o.resolve)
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

// dig walks a decoded JSON value along keys (map keys or slice indexes).
func dig(v any, keys ...any) any {
	for _, k := range keys {
		switch k := k.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			s, _ := v.([]any)
			if k >= len(s) {
				return nil
			}
			v = s[k]
		}
	}
	return v
}

const resolveTestLink = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?security=reality&sni=www.microsoft.com&pbk=Y8Wq7JqyZ7gQ1xZy9XoQ3hR1n0bJw0mFQ8TQyVb5yGk&sid=ab&fp=chrome&type=tcp&encryption=none"

func TestServerResolveConfig(t *testing.T) {
	without := linkConfig(t, resolveTestLink, false, directDialOptions{})
	with := linkConfig(t, resolveTestLink, false, directDialOptions{resolve: mustResolve(t, "https://common.dot.dns.yandex.net/dns-query", "")})

	proxyWithout, proxyWith := outboundByTag(t, without, "proxy"), outboundByTag(t, with, "proxy")
	if v := dig(proxyWithout, "streamSettings", "sockopt", "domainStrategy"); v != nil {
		t.Errorf("without the flag: domainStrategy = %v", v)
	}
	if v := dig(proxyWith, "streamSettings", "sockopt", "domainStrategy"); v != "UseIPv4v6" {
		t.Errorf("domainStrategy = %v, want UseIPv4v6", v)
	}
	// The server address, REALITY serverName and everything else in the outbound stay as they are.
	if v := dig(proxyWith, "settings", "vnext", 0, "address"); v != "vpn.example.com" {
		t.Errorf("server address = %v, want the domain", v)
	}
	if v := dig(proxyWith, "streamSettings", "realitySettings", "serverName"); v != "www.microsoft.com" {
		t.Errorf("serverName = %v", v)
	}
	// It was the only sockopt field (no -tcp-user-timeout here).
	delete(dig(proxyWith, "streamSettings").(map[string]any), "sockopt")
	if !reflect.DeepEqual(proxyWith, proxyWithout) {
		t.Errorf("the outbound changed beyond domainStrategy:\n%v\n%v", proxyWith, proxyWithout)
	}

	// DNS: the -dns servers stay first, the DoH one is added for the server's domain only.
	if got := dig(without, "dns", "servers"); !reflect.DeepEqual(got, []any{"8.8.8.8"}) {
		t.Errorf("without the flag: servers = %v", got)
	}
	servers := dig(with, "dns", "servers").([]any)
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
	v4 := linkConfig(t, resolveTestLink, false, directDialOptions{queryStrategy: "UseIPv4", resolve: mustResolve(t, "https://dns.example.com/dns-query", "")})
	if v := dig(outboundByTag(t, v4, "proxy"), "streamSettings", "sockopt", "domainStrategy"); v != "UseIPv4" {
		t.Errorf("UseIPv4: domainStrategy = %v", v)
	}
}

func TestServerResolveBootstrapIP(t *testing.T) {
	xcfg := linkConfig(t, resolveTestLink, false, directDialOptions{resolve: mustResolve(t, "https://common.dot.dns.yandex.net/dns-query", "77.88.8.8")})
	servers := dig(xcfg, "dns", "servers").([]any)
	doh := servers[len(servers)-1].(map[string]any)
	if doh["address"] != "https://common.dot.dns.yandex.net/dns-query" || doh["tag"] != serverResolveDNSTag {
		t.Errorf("DoH server = %v", doh)
	}
	out := outboundByTag(t, xcfg, serverResolveOutTag)
	if out["protocol"] != "freedom" || dig(out, "settings", "redirect") != "77.88.8.8:443" {
		t.Errorf("bootstrap outbound = %v", out)
	}
	rule := dig(xcfg, "routing", "rules", 0)
	wantRule := map[string]any{"type": "field", "inboundTag": []any{serverResolveDNSTag}, "outboundTag": serverResolveOutTag}
	if !reflect.DeepEqual(rule, wantRule) {
		t.Errorf("first rule = %v, want %v", rule, wantRule)
	}
}

func TestServerResolveNotApplied(t *testing.T) {
	r := mustResolve(t, "https://dns.example.com/dns-query", "")
	unchanged := func(name string, xcfg map[string]any) {
		t.Helper()
		if v := dig(outboundByTag(t, xcfg, "proxy"), "streamSettings", "sockopt", "domainStrategy"); v != nil {
			t.Errorf("%s: domainStrategy = %v", name, v)
		}
		if got := dig(xcfg, "dns", "servers"); len(got.([]any)) != 1 {
			t.Errorf("%s: servers = %v", name, got)
		}
	}
	// A server given by IP needs no lookup.
	unchanged("ip", linkConfig(t, "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.7:443?security=tls&sni=vpn.example.com&type=ws&host=cdn.example.com&encryption=none", false, directDialOptions{resolve: r}))
	// -socks5-chain: the SOCKS5 proxy resolves the server address.
	cfg, _ := parseProxyLink(resolveTestLink)
	if w := applyDirectDialOptions([]*ProxyConfig{cfg}, true, directDialOptions{resolve: r}); cfg.ResolveStrategy != "" || len(w) != 1 || !strings.Contains(w[0], "-local-socks5") {
		t.Errorf("chain: strategy %q, warnings %q", cfg.ResolveStrategy, w)
	}
	unchanged("chain", linkConfig(t, resolveTestLink, true, directDialOptions{resolve: r}))
	// The kernel's own local address (-local-address).
	local, _ := parseProxyLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@localhost:443?security=tls&sni=vpn.example.com&encryption=none")
	if applyDirectDialOptions([]*ProxyConfig{local}, false, directDialOptions{resolve: r}); local.ResolveStrategy != "" {
		t.Errorf("localhost: strategy %q", local.ResolveStrategy)
	}
	// -xray-json ignores it with a warning (its config brings its own DNS).
	if got := xrayJSONIgnored([]namedFlag{{"-fragment", false}, {"-noise", true}, {"-server-resolve-doh", true}}); !reflect.DeepEqual(got, []string{"-noise", "-server-resolve-doh"}) {
		t.Errorf("xray-json ignored = %v", got)
	}
}

// TestServerResolveDualRouteChain: with -socks5-chain -direct-address only the direct outbound
// resolves through DoH; the chained one leaves the address to the SOCKS5 proxy.
func TestServerResolveDualRouteChain(t *testing.T) {
	cfg, _ := parseProxyLink(resolveTestLink)
	cfgs := []*ProxyConfig{cfg}
	applyDirectDialOptions(cfgs, false, directDialOptions{resolve: mustResolve(t, "https://dns.example.com/dns-query", "")})
	raw, err := buildXrayConfig(cfgs, "127.0.0.1:1081", "", "", "127.0.0.1:1080", "", []string{"8.8.8.8"}, "", false, 30, 0, "", "",
		routeSpec{}, "http://x/", false, true, true, mustResolve(t, "https://dns.example.com/dns-query", ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serial.LoadJSONConfig(strings.NewReader(string(raw))); err != nil {
		t.Fatal(err)
	}
	var xcfg map[string]any
	json.Unmarshal(raw, &xcfg)
	if v := dig(outboundByTag(t, xcfg, "direct"), "streamSettings", "sockopt", "domainStrategy"); v != "UseIPv4v6" {
		t.Errorf("direct: domainStrategy = %v", v)
	}
	local := outboundByTag(t, xcfg, "local")
	if v := dig(local, "streamSettings", "sockopt", "domainStrategy"); v != nil {
		t.Errorf("local (chained): domainStrategy = %v", v)
	}
	if v := dig(local, "streamSettings", "sockopt", "dialerProxy"); v != "socks5-chain-out" {
		t.Errorf("local: dialerProxy = %v", v)
	}
}

func TestServerResolveTestLinks(t *testing.T) {
	r := mustResolve(t, "https://dns.example.com/dns-query", "1.1.1.1")
	cfg, _ := parseProxyLink("hy2://pass@vpn.example.com:443?sni=vpn.example.com")
	applyDirectDialOptions([]*ProxyConfig{cfg}, false, directDialOptions{resolve: r})
	xcfg := map[string]any{"dns": buildDNS([]string{"8.8.8.8"}, ""), "outbounds": []any{buildOutbound(cfg, "proxy", 0)}}
	applyServerResolve(xcfg, r, resolveDomains([]*ProxyConfig{cfg}), serverResolveTimeoutMs)
	// Hysteria2 dials through sockopt too.
	if v := dig(xcfg["outbounds"].([]any)[0], "streamSettings", "sockopt", "domainStrategy"); v != "UseIPv4v6" {
		t.Errorf("hysteria2: domainStrategy = %v", v)
	}
	if !needsOwnDialer(xcfg) {
		t.Error("a check resolving through Xray's DNS must run alone")
	}
	raw, _ := json.Marshal(xcfg)
	if _, err := serial.LoadJSONConfig(strings.NewReader(string(raw))); err != nil {
		t.Fatalf("Xray rejects the -test-links config: %v", err)
	}
}

// fakeDoH listens on a free local port as a DoH server that never answers: it records the TLS
// SNI of each connection and then fails the handshake (hang=false) or keeps the connection open
// without a word (hang=true).
type fakeDoH struct {
	port  int
	conns atomic.Int32
	mu    sync.Mutex
	sni   []string
}

func startFakeDoH(t *testing.T, hang bool) *fakeDoH {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDoH{port: ln.Addr().(*net.TCPAddr).Port}
	var held []net.Conn
	var heldMu sync.Mutex
	t.Cleanup(func() {
		ln.Close()
		heldMu.Lock()
		for _, c := range held {
			c.Close()
		}
		heldMu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.conns.Add(1)
			if hang {
				heldMu.Lock()
				held = append(held, c)
				heldMu.Unlock()
				continue
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				tls.Server(c, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
					f.mu.Lock()
					f.sni = append(f.sni, h.ServerName)
					f.mu.Unlock()
					return nil, errors.New("no DoH here")
				}}).Handshake()
			}()
		}
	}()
	return f
}

// TestServerResolveFallback runs real checks through Xray with a DoH server that fails (refuses
// TLS, or never answers): the proxy server's domain must then be resolved by the system resolver
// and the connection must work. The server is "localhost", which the system resolves to 127.0.0.1
// (the strategy is set directly: main and -test-links leave the local address alone).
func TestServerResolveFallback(t *testing.T) {
	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	port := startVLESSServer(t, uuid)
	target, _ := delayServer(t, measurableDelay)

	check := func(name string, r *serverResolve) {
		t.Helper()
		cfg, err := parseProxyLink(fmt.Sprintf("vless://%s@localhost:%d?security=none&type=tcp&encryption=none", uuid, port))
		if err != nil {
			t.Fatal(err)
		}
		cfg.ResolveStrategy = serverResolveStrategy("")
		// -dns is never asked for the server's domain (finalQuery), so this one isn't either.
		xcfg := map[string]any{"dns": buildDNS([]string{"192.0.2.1"}, ""), "outbounds": []any{buildOutbound(cfg, "proxy", 0)}}
		applyServerResolve(xcfg, r, []string{"localhost"}, serverResolveTimeoutMs)
		opts := linkTestOptions{url: target.URL, timeout: 10 * time.Second, rounds: 1}
		start := time.Now()
		if d, err := measureConfig(context.Background(), xcfg, opts, "invalid"); err != nil || d <= 0 {
			t.Errorf("%s: %v, %v; want the check to work through the system resolver", name, d, err)
		}
		t.Logf("%s: %v", name, time.Since(start).Round(time.Millisecond))
	}

	// DoH given by IP (https+local): its TLS handshake fails.
	refusing := startFakeDoH(t, false)
	check("refused", mustResolve(t, fmt.Sprintf("https://127.0.0.1:%d/dns-query", refusing.port), ""))
	if refusing.conns.Load() == 0 {
		t.Error("refused: the DoH server was never asked")
	}

	// DoH by name with a bootstrap IP: the name doesn't resolve at all, the connection must go to
	// the IP, with the name as TLS SNI.
	bootstrap := startFakeDoH(t, false)
	check("bootstrap", mustResolve(t, fmt.Sprintf("https://doh.invalid:%d/dns-query", bootstrap.port), "127.0.0.1"))
	bootstrap.mu.Lock()
	sni := bootstrap.sni
	bootstrap.mu.Unlock()
	if len(sni) == 0 || sni[0] != "doh.invalid" {
		t.Errorf("bootstrap: DoH connections' SNI = %q, want doh.invalid (and at least one connection)", sni)
	}

	// A DoH server that never answers: the lookup gives up after its timeout.
	hanging := startFakeDoH(t, true)
	check("hanging", mustResolve(t, fmt.Sprintf("https://127.0.0.1:%d/dns-query", hanging.port), ""))
	if hanging.conns.Load() == 0 {
		t.Error("hanging: the DoH server was never asked")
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
