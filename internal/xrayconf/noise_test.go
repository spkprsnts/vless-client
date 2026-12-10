package xrayconf

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"

	"vless-client/internal/testutil"
)

func mustNoise(t *testing.T, v string) map[string]any {
	t.Helper()
	m, err := ParseNoise(v)
	if err != nil || m == nil {
		t.Fatalf("parseNoise(%s) = %v, %v", v, m, err)
	}
	return m
}

func TestParseNoise(t *testing.T) {
	if m, err := ParseNoise(" "); m != nil || err != nil {
		t.Errorf("empty: %v, %v; want off", m, err)
	}
	valid := []string{
		`[{"rand":"10-20","delay":"10-16"}]`,
		`[{"type":"str","packet":"hello","delay":"5"}]`,
		`[{"type":"hex","packet":"deadbeef"},{"type":"base64","packet":"aGVsbG8=","delay":"1-2"}]`,
		`[{"type":"array","packet":[1,2,3]},{"rand":10,"randRange":"0-127"}]`,
	}
	for _, v := range valid {
		m := mustNoise(t, v)
		if m["type"] != "noise" || testutil.Dig(m, "settings", "noise") == nil {
			t.Errorf("%s: mask = %v", v, m)
		}
	}
	// Freedom's old {"type":"rand","packet":<range>} becomes finalmask's {"rand":<range>}.
	m := mustNoise(t, `[{"type":"rand","packet":"10-20","delay":"10-16"},{"type":"RAND","rand":"5"}]`)
	want := []any{map[string]any{"rand": "10-20", "delay": "10-16"}, map[string]any{"rand": "5"}}
	if got := testutil.Dig(m, "settings", "noise"); !reflect.DeepEqual(got, want) {
		t.Errorf("rand items = %v, want %v", got, want)
	}

	invalid := map[string]string{
		"notJSON":     `rand,10-20`,
		"object":      `{"rand":"10-20"}`,
		"empty":       `[]`,
		"notObject":   `["rand"]`,
		"unknownKey":  `[{"rand":"10-20","delays":"5"}]`,
		"badHex":      `[{"type":"hex","packet":"xyz"}]`,
		"badType":     `[{"type":"utf8","packet":"x"}]`,
		"randAndData": `[{"type":"str","packet":"x","rand":"10"}]`,
		"badRange":    `[{"rand":"10","randRange":"0-300"}]`,
		"badDelay":    `[{"rand":"10","delay":"a-b"}]`,
	}
	for name, v := range invalid {
		if m, err := ParseNoise(v); err == nil || !strings.Contains(err.Error(), "-noise") {
			t.Errorf("%s: %v, %v; want an error naming -noise", name, m, err)
		}
	}
}

// noiseOutbound builds the outbound of link with -noise noise as -link mode does, checks that Xray
// loads it, and returns its finalmask "udp" list and the warnings.
func noiseOutbound(t *testing.T, link string, noise map[string]any) ([]any, []string) {
	t.Helper()
	cfg, err := ParseProxyLink(link)
	if err != nil {
		t.Fatal(err)
	}
	warnings := ApplyDirectDialOptions([]*ProxyConfig{cfg}, false, DirectDialOptions{Noise: noise})
	ob := BuildOutbound(cfg, "proxy", 0)
	raw, _ := json.Marshal(map[string]any{"outbounds": []any{ob}})
	if _, err := serial.LoadJSONConfig(strings.NewReader(string(raw))); err != nil {
		t.Fatalf("Xray rejects %s: %v\n%s", link, err, raw)
	}
	udp, _ := testutil.Dig(ob, "streamSettings", "finalmask", "udp").([]any)
	return udp, warnings
}

// maskTypes lists the "type" of each mask.
func maskTypes(masks []any) []string {
	var types []string
	for _, m := range masks {
		types = append(types, m.(map[string]any)["type"].(string))
	}
	return types
}

func TestNoiseTransports(t *testing.T) {
	noise := mustNoise(t, `[{"rand":"10-20","delay":"10-16"}]`)
	udp := map[string]struct {
		link string
		want []string
	}{
		"hysteria2":      {"hy2://pass@vpn.example.com:443?sni=vpn.example.com", []string{"noise"}},
		"salamander":     {"hysteria2://pass@vpn.example.com:443/?obfs=salamander&obfs-password=secret12", []string{"salamander", "noise"}},
		"hop+salamander": {"hy2://pass@vpn.example.com:443?obfs=salamander&obfs-password=secret12&mport=20000-20010", []string{"salamander", "noise", "udphop"}},
		"hop":            {"hy2://pass@vpn.example.com:443?mport=20000-20010", []string{"noise", "udphop"}},
		"mkcp":           {"vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?type=kcp&security=tls&encryption=none", []string{"noise"}},
		"mkcp header":    {"vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?type=kcp&headerType=wechat&security=tls&encryption=none", []string{"mkcp-legacy", "noise"}},
		"xhttp h3":       {"vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?type=xhttp&security=tls&alpn=h3&path=/x&encryption=none", []string{"noise"}},
	}
	for name, c := range udp {
		masks, warnings := noiseOutbound(t, c.link, noise)
		if got := maskTypes(masks); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: udp masks = %v, want %v", name, got, c.want)
		}
		if len(warnings) != 0 {
			t.Errorf("%s: warnings %q", name, warnings)
		}
	}

	tcp := map[string]string{
		"vless tcp":   "vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?security=tls&type=tcp&encryption=none",
		"trojan":      "trojan://pass@vpn.example.com:443?security=tls",
		"ws":          "vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?security=tls&type=ws&path=/ws&encryption=none",
		"grpc":        "vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?security=reality&type=grpc&serviceName=g&pbk=Y8Wq7JqyZ7gQ1xZy9XoQ3hR1n0bJw0mFQ8TQyVb5yGk&encryption=none",
		"xhttp h2":    "vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?type=xhttp&security=tls&alpn=h2&path=/x&encryption=none",
		"xhttp h2+h3": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?type=xhttp&security=tls&alpn=h2,h3&encryption=none",
	}
	for name, link := range tcp {
		masks, warnings := noiseOutbound(t, link, noise)
		if len(masks) != 0 {
			t.Errorf("%s: udp masks %v on a TCP transport", name, maskTypes(masks))
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], "UDP transports") {
			t.Errorf("%s: warnings %q, want one about UDP transports", name, warnings)
		}
	}
}

func TestNoiseLinkMaskKept(t *testing.T) {
	own := `{"udp":[{"type":"noise","settings":{"noise":[{"type":"str","packet":"mine"}]}},{"type":"salamander","settings":{"password":"secret12"}}]}`
	masks, _ := noiseOutbound(t, "hy2://pass@vpn.example.com:443?fm="+url.QueryEscape(own), mustNoise(t, `[{"rand":"10-20"}]`))
	var want map[string]any
	json.Unmarshal([]byte(own), &want)
	if !reflect.DeepEqual(masks, want["udp"]) {
		t.Errorf("link's own masks changed: %v", masks)
	}
	if got := testutil.Dig(masks, 0, "settings", "noise", 0, "packet"); got != "mine" {
		t.Errorf("noise = %v, want the link's", got)
	}
}

func TestNoiseNotApplied(t *testing.T) {
	noise := mustNoise(t, `[{"rand":"10-20"}]`)
	// -socks5-chain (kcp, which could chain): not added, with a warning.
	cfg, _ := ParseProxyLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?type=kcp&security=none&encryption=none")
	if w := ApplyDirectDialOptions([]*ProxyConfig{cfg}, true, DirectDialOptions{Noise: noise}); cfg.Noise != nil || len(w) != 1 || !strings.Contains(w[0], "-local-socks5") {
		t.Errorf("chain: noise %v, warnings %q", cfg.Noise, w)
	}
	// The kernel's own local address.
	local, _ := ParseProxyLink("hy2://pass@127.0.0.1:443?sni=vpn.example.com")
	if ApplyDirectDialOptions([]*ProxyConfig{local}, false, DirectDialOptions{Noise: noise}); local.Noise != nil {
		t.Error("local address: noise added")
	}
}

func TestNoiseWireGuard(t *testing.T) {
	noise := mustNoise(t, `[{"type":"str","packet":"hello","delay":"5"}]`)
	iface := &WireGuardInterfaceConfig{PrivateKey: "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=", Address: []string{"10.0.0.2/32"}}
	peer := &WireGuardPeerConfig{PublicKey: "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=", Endpoint: "203.0.113.7:51820"}
	for _, n := range []map[string]any{nil, noise} {
		raw, err := BuildWireGuardXrayConfig(iface, peer, "127.0.0.1:1080", "", []string{"8.8.8.8"}, "", false, "", "", RouteSpec{}, false, n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := serial.LoadJSONConfig(strings.NewReader(string(raw))); err != nil {
			t.Fatalf("Xray rejects the WireGuard config: %v", err)
		}
		var xcfg map[string]any
		json.Unmarshal(raw, &xcfg)
		ss := testutil.Dig(outboundByTag(t, xcfg, "proxy"), "streamSettings")
		if n == nil && ss != nil {
			t.Errorf("without -noise: streamSettings %v", ss)
		}
		if n != nil && !reflect.DeepEqual(testutil.Dig(ss, "finalmask", "udp"), []any{map[string]any{"type": "noise", "settings": map[string]any{"noise": []any{map[string]any{"type": "str", "packet": "hello", "delay": "5"}}}}}) {
			t.Errorf("with -noise: streamSettings %v", ss)
		}
	}
}

func TestNoiseTestLinks(t *testing.T) {
	// -test-links builds the outbound through the same ApplyDirectDialOptions as -link.
	cfg, _ := ParseProxyLink("hy2://pass@vpn.example.com:443")
	ApplyDirectDialOptions([]*ProxyConfig{cfg}, false, DirectDialOptions{Noise: mustNoise(t, `[{"rand":"10-20"}]`)})
	if got := maskTypes(testutil.Dig(BuildOutbound(cfg, "proxy", 0), "streamSettings", "finalmask", "udp").([]any)); !reflect.DeepEqual(got, []string{"noise"}) {
		t.Errorf("udp masks = %v", got)
	}
}

// dialMasked builds the stream settings of outbound ob the way Xray does and dials dest through
// its finalmask, as the transports do.
func dialMasked(t *testing.T, ob map[string]any, dest xnet.Destination) (net.Conn, error) {
	t.Helper()
	raw, _ := json.Marshal(testutil.Dig(ob, "streamSettings"))
	var sc conf.StreamConfig
	if err := json.Unmarshal(raw, &sc); err != nil {
		t.Fatal(err)
	}
	pb, err := sc.Build()
	if err != nil {
		t.Fatal(err)
	}
	mss, err := internet.ToMemoryStreamConfig(pb)
	if err != nil {
		t.Fatal(err)
	}
	return mss.FinalMask.DialUDP(context.Background(), dest)
}

// TestNoiseOnTheWire dials a Hysteria2 outbound with Salamander and -noise against a local UDP
// socket: the noise packet must come first and as it is, the real packet after it, obfuscated.
func TestNoiseOnTheWire(t *testing.T) {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.LocalAddr().(*net.UDPAddr).Port

	cfg, _ := ParseProxyLink("hy2://pass@127.0.0.1:443?obfs=salamander&obfs-password=secret12")
	cfg.Noise = mustNoise(t, `[{"type":"str","packet":"NOISE-1"},{"type":"hex","packet":"4e4f4953452d32","delay":"1"}]`)
	conn, err := dialMasked(t, BuildOutbound(cfg, "proxy", 0), xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := []byte("the real first packet")
	if _, err := conn.(net.PacketConn).WriteTo(payload, ln.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	ln.SetReadDeadline(time.Now().Add(3 * time.Second))
	var got [][]byte
	buf := make([]byte, 2048)
	for range 3 {
		n, _, err := ln.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, bytes.Clone(buf[:n]))
	}
	if string(got[0]) != "NOISE-1" || string(got[1]) != "NOISE-2" {
		t.Errorf("first datagrams = %q, %q; want the noise packets as they are", got[0], got[1])
	}
	if bytes.Contains(got[2], payload) || len(got[2]) <= len(payload) {
		t.Errorf("third datagram %q: want the real packet, salamander-obfuscated", got[2])
	}
}

// TestUDPHopDialsWithOtherMasks: udphop must be the last "udp" mask (xray-core reverses the list
// and wants the mask that dials first), or every dial fails with "incorrect index".
func TestUDPHopDialsWithOtherMasks(t *testing.T) {
	for _, link := range []string{
		"hy2://pass@127.0.0.1:443?obfs=salamander&obfs-password=secret12&mport=20000-20010",
		// The old quicParams.udpHop of fm= is migrated the same way.
		"hy2://pass@127.0.0.1:443?fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"secret12"}}],"quicParams":{"udpHop":{"ports":"20000-20010"}}}`),
	} {
		cfg, _ := ParseProxyLink(link)
		cfg.Noise = mustNoise(t, `[{"rand":"10-20"}]`)
		ob := BuildOutbound(cfg, "proxy", 0)
		if got := maskTypes(testutil.Dig(ob, "streamSettings", "finalmask", "udp").([]any)); !reflect.DeepEqual(got, []string{"salamander", "noise", "udphop"}) {
			t.Errorf("%s: masks %v", link, got)
		}
		conn, err := dialMasked(t, ob, xnet.UDPDestination(xnet.LocalHostIP, 20000))
		if err != nil {
			t.Errorf("%s: dial: %v", link, err)
			continue
		}
		conn.Close()
	}
}
