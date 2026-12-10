package linktest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/infra/conf/serial"

	"vless-client/internal/testutil"
	"vless-client/internal/xrayconf"
)

func TestServerResolveTestLinks(t *testing.T) {
	r := mustResolve(t, "https://dns.example.com/dns-query", "1.1.1.1")
	cfg, _ := xrayconf.ParseProxyLink("hy2://pass@vpn.example.com:443?sni=vpn.example.com")
	xrayconf.ApplyDirectDialOptions([]*xrayconf.ProxyConfig{cfg}, false, xrayconf.DirectDialOptions{Resolve: r})
	xcfg := map[string]any{"dns": xrayconf.BuildDNS([]string{"8.8.8.8"}, ""), "outbounds": []any{xrayconf.BuildOutbound(cfg, "proxy", 0)}}
	xrayconf.ApplyServerResolve(xcfg, r, xrayconf.ResolveDomains([]*xrayconf.ProxyConfig{cfg}), xrayconf.ServerResolveTimeoutMs)
	// Hysteria2 dials through sockopt too.
	if v := testutil.Dig(xcfg["outbounds"].([]any)[0], "streamSettings", "sockopt", "domainStrategy"); v != "UseIPv4v6" {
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

// TestServerResolveFallback runs real checks through Xray with a DoH server that fails (refuses
// TLS, or never answers): the proxy server's domain must then be resolved by the system resolver
// and the connection must work. The server is "localhost", which the system resolves to 127.0.0.1
// (the strategy is set directly: main and -test-links leave the local address alone).
func TestServerResolveFallback(t *testing.T) {
	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	port := testutil.StartVLESSServer(t, uuid)
	target, _ := testutil.DelayServer(t, testutil.MeasurableDelay)

	check := func(name string, r *xrayconf.ServerResolve) {
		t.Helper()
		cfg, err := xrayconf.ParseProxyLink(fmt.Sprintf("vless://%s@localhost:%d?security=none&type=tcp&encryption=none", uuid, port))
		if err != nil {
			t.Fatal(err)
		}
		cfg.ResolveStrategy = xrayconf.ServerResolveStrategy("")
		// -dns is never asked for the server's domain (finalQuery), so this one isn't either.
		xcfg := map[string]any{"dns": xrayconf.BuildDNS([]string{"192.0.2.1"}, ""), "outbounds": []any{xrayconf.BuildOutbound(cfg, "proxy", 0)}}
		xrayconf.ApplyServerResolve(xcfg, r, []string{"localhost"}, xrayconf.ServerResolveTimeoutMs)
		opts := Options{URL: target.URL, Timeout: 10 * time.Second, Rounds: 1}
		start := time.Now()
		if d, err := measureConfig(context.Background(), xcfg, opts, "invalid"); err != nil || d <= 0 {
			t.Errorf("%s: %v, %v; want the check to work through the system resolver", name, d, err)
		}
		t.Logf("%s: %v", name, time.Since(start).Round(time.Millisecond))
	}

	// DoH given by IP (https+local): its TLS handshake fails.
	refusing := testutil.StartFakeDoH(t, false)
	check("refused", mustResolve(t, fmt.Sprintf("https://127.0.0.1:%d/dns-query", refusing.Port), ""))
	if refusing.Conns.Load() == 0 {
		t.Error("refused: the DoH server was never asked")
	}

	// DoH by name with a bootstrap IP: the name doesn't resolve at all, the connection must go to
	// the IP, with the name as TLS SNI.
	bootstrap := testutil.StartFakeDoH(t, false)
	check("bootstrap", mustResolve(t, fmt.Sprintf("https://doh.invalid:%d/dns-query", bootstrap.Port), "127.0.0.1"))
	bootstrap.Mu.Lock()
	sni := bootstrap.SNI
	bootstrap.Mu.Unlock()
	if len(sni) == 0 || sni[0] != "doh.invalid" {
		t.Errorf("bootstrap: DoH connections' SNI = %q, want doh.invalid (and at least one connection)", sni)
	}

	// A DoH server that never answers: the lookup gives up after its timeout.
	hanging := testutil.StartFakeDoH(t, true)
	check("hanging", mustResolve(t, fmt.Sprintf("https://127.0.0.1:%d/dns-query", hanging.Port), ""))
	if hanging.Conns.Load() == 0 {
		t.Error("hanging: the DoH server was never asked")
	}
}

func mustResolve(t *testing.T, doh, ip string) *xrayconf.ServerResolve {
	t.Helper()
	r, err := xrayconf.ParseServerResolve(doh, ip)
	if err != nil || r == nil {
		t.Fatalf("ParseServerResolve(%q, %q) = %v, %v", doh, ip, r, err)
	}
	return r
}
