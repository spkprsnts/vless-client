package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"context"
	"time"

	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/router"
	xserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"

	// Blank imports for xray-core features.
	// These are required to register the components with the core.
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/observatory"
	_ "github.com/xtls/xray-core/app/observatory/burst"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/stats"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/wireguard"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/websocket"

	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/dns/fakedns"
	_ "github.com/xtls/xray-core/app/router"
)

// ProxyConfig holds a parsed proxy link. Protocol is "vless", "trojan", or "hysteria2".
// Credential is the UUID (vless), password (trojan), or auth string (hysteria2).
type ProxyConfig struct {
	Protocol   string
	Credential string
	Address    string
	Port       int
	Params     map[string]string
	// Fragment is the -fragment finalmask TCP mask, set only on configs that dial the real
	// server directly (see main) - see applyFragment.
	Fragment map[string]any
	// TCPUserTimeout is the -tcp-user-timeout in seconds, set only on configs whose TCP
	// connection to the real server is dialed from this process (see main) - see applySockopt.
	TCPUserTimeout int
	// Noise is the -noise finalmask UDP mask, set on the same configs as Fragment - see applyNoise.
	Noise map[string]any
	// ResolveStrategy is the sockopt.domainStrategy the server's domain is resolved with through
	// -server-resolve-doh, set on the same configs as Fragment when Address is a domain - see
	// serverresolve.go.
	ResolveStrategy string
}

// WireGuard config structs
type WireGuardInterfaceConfig struct {
	PrivateKey string
	Address    []string
	MTU        int
}

type WireGuardPeerConfig struct {
	PublicKey    string
	PresharedKey string
	Endpoint     string
	KeepAlive    int
}

// FileConfig mirrors the CLI flags for use in an optional YAML config file.
// Any flag explicitly passed on the command line overrides the corresponding value here.
type FileConfig struct {
	Link           string `yaml:"link"`
	WG             string `yaml:"wg"`
	WGPrivateKey   string `yaml:"wg_private_key"`
	WGPublicKey    string `yaml:"wg_public_key"`
	WGPresharedKey string `yaml:"wg_preshared_key"`
	WGEndpoint     string `yaml:"wg_endpoint"`
	WGAddress      string `yaml:"wg_address"`
	WGMTU          *int   `yaml:"wg_mtu"`
	WGKeepAlive    *int   `yaml:"wg_keepalive"`
	Listen         string `yaml:"listen"`
	HTTP           string `yaml:"http"`
	DNS            string `yaml:"dns"`
	DNSQuery       string `yaml:"dns_query_strategy"`
	LocalAddress   string `yaml:"local_address"`
	DirectAddress  string `yaml:"direct_address"`
	LocalSocks5    string `yaml:"local_socks5"`
	Socks5Chain    *bool  `yaml:"socks5_chain"`
	HCInterval     *int   `yaml:"hc_interval"`
	HCDestination  string `yaml:"hc_destination"`
	Mux            *int   `yaml:"mux"`
	Debug          *bool  `yaml:"debug"`
	StatsSocket    string `yaml:"stats_socket"`
	ProxyUser      string `yaml:"proxy_user"`
	ProxyPass      string `yaml:"proxy_pass"`
	AssetsPath     string `yaml:"assets_path"`
	RouteDirect    string `yaml:"route_direct"`
	RouteBlock     string `yaml:"route_block"`
	DPISocks       string `yaml:"dpi_socks"`
	RouteDPI       string `yaml:"route_dpi"`
	Routing        string `yaml:"routing"`
	DPICheck       string `yaml:"dpi_check"`
	DPIInterval    *int   `yaml:"dpi_check_interval"`
	FakeDNS        *bool  `yaml:"fakedns"`
	Fragment       string `yaml:"fragment"`
	Noise          string `yaml:"noise"`
	ResolveDoH     string `yaml:"server_resolve_doh"`
	ResolveIP      string `yaml:"server_resolve_ip"`
	TCPUserTimeout *int   `yaml:"tcp_user_timeout"`
	XrayJSON       string `yaml:"xray_json"`
	// XrayJSONAlt accepts the flag's own spelling as the key too.
	XrayJSONAlt string `yaml:"xray-json"`
}

// loadFileConfig reads and parses the YAML config at path. If the file is missing and
// explicit is false (i.e. the caller didn't ask for it via -config), that's not an error —
// it just means no config file is in use.
func loadFileConfig(path string, explicit bool) (*FileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && !explicit {
			return nil, nil
		}
		return nil, err
	}
	var cfg FileConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return &cfg, nil
}

// applyFileConfig fills flag values from the file config, skipping any flag the user
// explicitly set on the command line (those always win).
func applyFileConfig(fc *FileConfig, setFlags map[string]bool, link, wgConfigPath, wgPrivateKey, wgPublicKey, wgPresharedKey, wgEndpoint, wgAddress, listen, httpSep, dnsServers, dnsQueryStrategy, localAddress, directAddress, localSocks5, statsSocket, proxyUser, proxyPass, assetsPath, routeDirect, routeBlock, hcDestination, fragment, dpiSocks, routeDPI, dpiCheck *string, wgMTU, wgKeepAlive, hcInterval, muxConcurrency, dpiCheckInterval, tcpUserTimeout *int, debug, fakeDNS, socks5Chain *bool, xrayJSON, noise, serverResolveDoH, serverResolveIP, routing *string) {
	str := func(name string, dst *string, src string) {
		if !setFlags[name] && src != "" {
			*dst = src
		}
	}
	intp := func(name string, dst *int, src *int) {
		if !setFlags[name] && src != nil {
			*dst = *src
		}
	}
	boolp := func(name string, dst *bool, src *bool) {
		if !setFlags[name] && src != nil {
			*dst = *src
		}
	}

	str("link", link, fc.Link)
	str("wg", wgConfigPath, fc.WG)
	str("wg-private-key", wgPrivateKey, fc.WGPrivateKey)
	str("wg-public-key", wgPublicKey, fc.WGPublicKey)
	str("wg-preshared-key", wgPresharedKey, fc.WGPresharedKey)
	str("wg-endpoint", wgEndpoint, fc.WGEndpoint)
	str("wg-address", wgAddress, fc.WGAddress)
	intp("wg-mtu", wgMTU, fc.WGMTU)
	intp("wg-keepalive", wgKeepAlive, fc.WGKeepAlive)
	str("listen", listen, fc.Listen)
	str("http", httpSep, fc.HTTP)
	str("dns", dnsServers, fc.DNS)
	str("dns-query-strategy", dnsQueryStrategy, fc.DNSQuery)
	str("local-address", localAddress, fc.LocalAddress)
	str("direct-address", directAddress, fc.DirectAddress)
	str("local-socks5", localSocks5, fc.LocalSocks5)
	intp("hc-interval", hcInterval, fc.HCInterval)
	str("hc-destination", hcDestination, fc.HCDestination)
	intp("mux", muxConcurrency, fc.Mux)
	boolp("debug", debug, fc.Debug)
	str("stats-socket", statsSocket, fc.StatsSocket)
	str("proxy-user", proxyUser, fc.ProxyUser)
	str("proxy-pass", proxyPass, fc.ProxyPass)
	str("assets-path", assetsPath, fc.AssetsPath)
	str("route-direct", routeDirect, fc.RouteDirect)
	str("route-block", routeBlock, fc.RouteBlock)
	str("dpi-socks", dpiSocks, fc.DPISocks)
	str("route-dpi", routeDPI, fc.RouteDPI)
	str("routing", routing, fc.Routing)
	str("dpi-check", dpiCheck, fc.DPICheck)
	intp("dpi-check-interval", dpiCheckInterval, fc.DPIInterval)
	boolp("fakedns", fakeDNS, fc.FakeDNS)
	str("fragment", fragment, fc.Fragment)
	intp("tcp-user-timeout", tcpUserTimeout, fc.TCPUserTimeout)
	boolp("socks5-chain", socks5Chain, fc.Socks5Chain)
	str("xray-json", xrayJSON, fc.XrayJSON)
	str("xray-json", xrayJSON, fc.XrayJSONAlt)
	str("noise", noise, fc.Noise)
	str("server-resolve-doh", serverResolveDoH, fc.ResolveDoH)
	str("server-resolve-ip", serverResolveIP, fc.ResolveIP)
}

// Simple INI parser for WireGuard config
func parseWireGuardConfig(path string) (*WireGuardInterfaceConfig, *WireGuardPeerConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	iface := &WireGuardInterfaceConfig{}
	peer := &WireGuardPeerConfig{}
	inInterfaceSection := false
	inPeerSection := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.EqualFold(line, "[Interface]") {
			inInterfaceSection = true
			inPeerSection = false
			continue
		}

		if strings.EqualFold(line, "[Peer]") {
			inPeerSection = true
			inInterfaceSection = false
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])

		if inInterfaceSection {
			switch strings.ToLower(key) {
			case "privatekey":
				iface.PrivateKey = value
			case "address":
				for addr := range strings.SplitSeq(value, ",") {
					iface.Address = append(iface.Address, strings.TrimSpace(addr))
				}
			case "mtu":
				iface.MTU, _ = strconv.Atoi(value)
			}
		} else if inPeerSection {
			switch strings.ToLower(key) {
			case "publickey":
				peer.PublicKey = value
			case "presharedkey":
				peer.PresharedKey = value
			case "endpoint":
				peer.Endpoint = value
			case "persistentkeepalive":
				peer.KeepAlive, _ = strconv.Atoi(value)
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}

	if iface.PrivateKey == "" || peer.PublicKey == "" || peer.Endpoint == "" {
		return nil, nil, fmt.Errorf("invalid wireguard config: missing PrivateKey, PublicKey, or Endpoint")
	}

	return iface, peer, nil
}

// buildInbounds - вспомогательная функция для генерации входящих соединений SOCKS/HTTP с поддержкой авторизации
func buildInbounds(listenAddr, httpAddr, authUser, authPass string, fakeDNS bool) []any {
	var inbounds []any
	listenHost, listenPortStr, _ := net.SplitHostPort(listenAddr)
	listenPort, _ := strconv.Atoi(listenPortStr)

	destOverride := []string{"http", "tls", "quic"}
	if fakeDNS {
		// Lets the dispatcher recover the real domain when a connection targets a
		// fake IP handed out by the "fakedns" DNS server, so domain-based routing
		// (including geosite rules) still works for apps that resolve via IP first.
		destOverride = append(destOverride, "fakedns")
	}

	socksSettings := map[string]any{"udp": true}
	if authUser != "" || authPass != "" {
		socksSettings["auth"] = "password"
		socksSettings["accounts"] = []any{
			map[string]any{"user": authUser, "pass": authPass},
		}
	}

	inbounds = append(inbounds, map[string]any{
		"tag":      "socks-in",
		"listen":   listenHost,
		"port":     listenPort,
		"protocol": "socks",
		"settings": socksSettings,
		"sniffing": map[string]any{
			"enabled":      true,
			"destOverride": destOverride,
		},
	})

	if httpAddr != "" {
		httpHost, httpPortStr, _ := net.SplitHostPort(httpAddr)
		httpPort, _ := strconv.Atoi(httpPortStr)

		httpSettings := map[string]any{"timeout": 0}
		if authUser != "" || authPass != "" {
			httpSettings["accounts"] = []any{
				map[string]any{"user": authUser, "pass": authPass},
			}
		}

		inbounds = append(inbounds, map[string]any{
			"listen":   httpHost,
			"port":     httpPort,
			"protocol": "http",
			"settings": httpSettings,
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": destOverride,
			},
		})
	}
	return inbounds
}

// withFakeDNS prepends the special "fakedns" nameserver, which always returns a synthetic IP
// for a domain instead of doing a real lookup; Xray auto-fills a matching IP pool for it, and
// the dispatcher recovers the real domain from that fake IP (via the "fakedns" destOverride
// buildInbounds adds) so domain-based routing keeps working for apps that resolve via IP first.
func withFakeDNS(dns []string, fakeDNS bool) []string {
	if !fakeDNS {
		return dns
	}
	return append([]string{"fakedns"}, dns...)
}

// buildDNS builds Xray's "dns" section. queryStrategy also applies to what dns-out answers:
// with UseIPv4, AAAA queries get an empty NOERROR reply.
func buildDNS(servers []string, queryStrategy string) map[string]any {
	dns := map[string]any{"servers": servers}
	if queryStrategy != "" {
		dns["queryStrategy"] = queryStrategy
	}
	return dns
}

// dns builds the "dns" section for b: buildDNS, plus dns.tag when b needs one (see routingDNSTag).
func (b builtRouting) dns(servers []string, queryStrategy string) map[string]any {
	dns := buildDNS(servers, queryStrategy)
	if b.dnsTag != "" {
		dns["tag"] = b.dnsTag
	}
	return dns
}

// parseFragment turns -fragment's "packets,length,delay" into Xray's finalmask "fragment"
// TCP mask (length and delay are ranges like "100-200", delay in ms).
func parseFragment(v string) (map[string]any, error) {
	if strings.TrimSpace(v) == "" {
		return nil, nil
	}
	parts := strings.Split(v, ",")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid -fragment %q (want packets,length,delay, e.g. tlshello,100-200,10-20)", v)
	}
	return map[string]any{
		"type": "fragment",
		"settings": map[string]any{
			"packets": strings.TrimSpace(parts[0]),
			"length":  strings.TrimSpace(parts[1]),
			"delay":   strings.TrimSpace(parts[2]),
		},
	}, nil
}

// applyFragment adds cfg.Fragment as a finalmask TCP mask. Only TLS/REALITY connections have a
// ClientHello to split, and mKCP runs over UDP. A link that brings its own TCP masks via fm=
// keeps them as they are.
func applyFragment(streamSettings map[string]any, cfg *ProxyConfig) {
	if cfg.Fragment == nil {
		return
	}
	if security := streamSettings["security"]; security != "tls" && security != "reality" {
		return
	}
	if network, _ := streamSettings["network"].(string); network == "kcp" || network == "mkcp" {
		return
	}
	fm, _ := streamSettings["finalmask"].(map[string]any)
	if fm == nil {
		fm = map[string]any{}
		streamSettings["finalmask"] = fm
	}
	if tcp, _ := fm["tcp"].([]any); len(tcp) > 0 {
		return
	}
	fm["tcp"] = []any{cfg.Fragment}
}

// directDialOptions are the flags that only apply to connections dialed straight to the server.
type directDialOptions struct {
	fragment, noise map[string]any
	resolve         *serverResolve
	queryStrategy   string
}

// applyDirectDialOptions sets o on the -link cfgs whose connection goes straight onto the network:
// not to the kernel's own local address (-local-address), and not when the only route is a hop
// chained through -local-socks5 (chainedOnly; that SOCKS5 proxy also resolves the server address
// itself). -server-resolve-doh further needs a domain to resolve. It returns the lines to log:
// warnings, and a note on what -server-resolve-doh does.
func applyDirectDialOptions(cfgs []*ProxyConfig, chainedOnly bool, o directDialOptions) []string {
	var warnings []string
	if o.fragment != nil && !chainedOnly {
		for _, c := range cfgs {
			if !isLocalHost(c.Address) {
				c.Fragment = o.fragment
			}
		}
	}
	if o.noise != nil && len(cfgs) > 0 {
		switch {
		case chainedOnly:
			warnings = append(warnings, "warning: -noise does not apply to connections chained through -local-socks5 and will be ignored")
		case !linkUsesUDP(cfgs[0]):
			warnings = append(warnings, fmt.Sprintf("warning: -noise only applies to UDP transports (hysteria2, mKCP, XHTTP over HTTP/3) and is ignored for this %s link", cfgs[0].Protocol))
		default:
			for _, c := range cfgs {
				if !isLocalHost(c.Address) {
					c.Noise = o.noise
				}
			}
		}
	}
	if o.resolve != nil {
		if chainedOnly {
			return append(warnings, "warning: -server-resolve-doh does not apply to connections chained through -local-socks5 (the SOCKS5 proxy resolves the server address) and will be ignored")
		}
		strategy := serverResolveStrategy(o.queryStrategy)
		for _, c := range cfgs {
			if serverAddressResolvable(c.Address) {
				c.ResolveStrategy = strategy
			}
		}
		if len(resolveDomains(cfgs)) > 0 {
			warnings = append(warnings, fmt.Sprintf("Server address: resolved through DoH %s (system resolver if it doesn't answer)", o.resolve.describe()))
		} else {
			warnings = append(warnings, "Server address needs no lookup (an IP or the local -local-address): -server-resolve-doh is ignored")
		}
	}
	return warnings
}

// namedFlag is a flag's name and whether it was given.
type namedFlag struct {
	name string
	set  bool
}

// xrayJSONIgnored returns the names of the flags in flags that are set: with -xray-json they are
// ignored with a warning.
func xrayJSONIgnored(flags []namedFlag) []string {
	var names []string
	for _, f := range flags {
		if f.set {
			names = append(names, f.name)
		}
	}
	return names
}

// tcpKeepAliveSeconds is the keepalive idle time and probe interval set alongside
// TCP_USER_TIMEOUT. xray-core's dialer already enables keepalive, but at 45s/45s.
const tcpKeepAliveSeconds = 15

// applySockopt sets streamSettings.sockopt.tcpUserTimeout (Xray takes milliseconds) from
// cfg.TCPUserTimeout, so a connection left on a dead network is dropped after that long
// without an ACK instead of after the kernel's ~15 minutes of retransmits. Keepalive is
// tightened too so an idle dead connection is found as well: TCP_USER_TIMEOUT also bounds
// unanswered keepalive probes. mKCP runs over UDP and has no TCP socket to configure.
func applySockopt(streamSettings map[string]any, cfg *ProxyConfig) {
	if cfg.TCPUserTimeout <= 0 {
		return
	}
	if network, _ := streamSettings["network"].(string); network == "kcp" || network == "mkcp" {
		return
	}
	sockopt, _ := streamSettings["sockopt"].(map[string]any)
	if sockopt == nil {
		sockopt = map[string]any{}
		streamSettings["sockopt"] = sockopt
	}
	sockopt["tcpUserTimeout"] = cfg.TCPUserTimeout * 1000
	sockopt["tcpKeepAliveIdle"] = tcpKeepAliveSeconds
	sockopt["tcpKeepAliveInterval"] = tcpKeepAliveSeconds
}

// isLocalHost reports whether host is a loopback/unspecified address, i.e. a local kernel's
// listener (-local-address) rather than the real server.
func isLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// normalizeQueryStrategy validates a -dns-query-strategy value and returns its canonical
// spelling. Xray itself silently falls back to UseIP on anything it doesn't recognize, which
// for a typo'd UseIPv4 would quietly hand out AAAA records again.
func normalizeQueryStrategy(v string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return "", nil
	case "useip":
		return "UseIP", nil
	case "useipv4":
		return "UseIPv4", nil
	case "useipv6":
		return "UseIPv6", nil
	}
	return "", fmt.Errorf("invalid DNS query strategy %q (want UseIP, UseIPv4 or UseIPv6)", v)
}

// dnsHijack returns the "dns-out" outbound and the routing rule that sends DNS reaching the
// SOCKS inbound to it, so queries forwarded as-is (e.g. by hev-socks5-tunnel, for the system
// resolver's UDP/53 traffic) are answered by Xray's own resolver instead of being proxied to
// whatever resolver IP the device was configured with. The rule is limited to "socks-in":
// Xray's own queries to plain-UDP DNS servers also pass through routing and would otherwise
// loop back into dns-out.
func dnsHijack() (outbound, rule map[string]any) {
	return dnsHijackTagged("dns-out")
}

// dnsHijackTagged is dnsHijack with the dns outbound tagged outboundTag (-xray-json uses a
// prefixed tag so it can't collide with the config's own outbounds).
func dnsHijackTagged(outboundTag string) (outbound, rule map[string]any) {
	outbound = map[string]any{"tag": outboundTag, "protocol": "dns"}
	rule = map[string]any{
		"type":        "field",
		"inboundTag":  []string{"socks-in"},
		"network":     "udp",
		"port":        53,
		"outboundTag": outboundTag,
	}
	return outbound, rule
}

// Generate Xray configuration for WireGuard
// noise, if set, is the -noise finalmask UDP mask: Xray's WireGuard outbound dials the peer
// through its streamSettings' finalmask.
func buildWireGuardXrayConfig(iface *WireGuardInterfaceConfig, peer *WireGuardPeerConfig, listenAddr, httpAddr string, dns []string, dnsQueryStrategy string, debug bool, authUser, authPass string, route routeSpec, fakeDNS bool, noise map[string]any) ([]byte, error) {
	logLevel := "error"
	logAccess := "none"
	if debug {
		logLevel = "debug"
		logAccess = ""
	}

	// Inbounds
	inbounds := buildInbounds(listenAddr, httpAddr, authUser, authPass, fakeDNS)
	dns = withFakeDNS(dns, fakeDNS)

	peerConfig := map[string]any{
		"publicKey": peer.PublicKey,
		"endpoint":  peer.Endpoint,
	}
	if peer.PresharedKey != "" {
		peerConfig["preSharedKey"] = peer.PresharedKey
	}
	if peer.KeepAlive > 0 {
		peerConfig["keepAlive"] = peer.KeepAlive
	}

	wgSettings := map[string]any{
		"secretKey": iface.PrivateKey,
		"address":   iface.Address,
		"peers":     []any{peerConfig},
	}
	if iface.MTU > 0 {
		wgSettings["mtu"] = iface.MTU
	}

	wgOutbound := map[string]any{
		"tag":      "proxy",
		"protocol": "wireguard",
		"settings": wgSettings,
	}
	if noise != nil {
		wgOutbound["streamSettings"] = map[string]any{"finalmask": map[string]any{"udp": []any{noise}}}
	}
	dnsOut, dnsRule := dnsHijack()
	outbounds := []any{wgOutbound, dnsOut}
	rt := route.build(map[string]any{"outboundTag": "proxy"})
	outbounds = append(outbounds, rt.outbounds...)
	routingRules := append([]any{dnsRule}, rt.rules...)
	routingRules = append(routingRules, rt.final)
	domainStrategy := rt.domainStrategy

	// Full configuration
	configJSON := map[string]any{
		"log":   map[string]any{"loglevel": logLevel, "access": logAccess},
		"stats": map[string]any{},
		"dns":   rt.dns(dns, dnsQueryStrategy),
		"policy": map[string]any{
			"system": map[string]any{
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": domainStrategy,
			"rules":          routingRules,
		},
	}
	return json.MarshalIndent(configJSON, "", "  ")
}

// parseProxyLink parses a vless://, trojan://, or hysteria2:// (hy2://) link. All four
// schemes share the same shape: scheme://credential@host:port[/][?params][#name].
func parseProxyLink(link string) (*ProxyConfig, error) {
	var protocol string
	switch {
	case strings.HasPrefix(link, "vless://"):
		protocol = "vless"
		link = strings.TrimPrefix(link, "vless://")
	case strings.HasPrefix(link, "trojan://"):
		protocol = "trojan"
		link = strings.TrimPrefix(link, "trojan://")
	case strings.HasPrefix(link, "hysteria2://"):
		protocol = "hysteria2"
		link = strings.TrimPrefix(link, "hysteria2://")
	case strings.HasPrefix(link, "hy2://"):
		protocol = "hysteria2"
		link = strings.TrimPrefix(link, "hy2://")
	default:
		return nil, fmt.Errorf("unsupported link scheme (expected vless://, trojan://, hysteria2://, or hy2://)")
	}

	parts := strings.SplitN(link, "@", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid %s link: missing '@'", protocol)
	}
	credential := parts[0]
	remaining := parts[1]

	hostPortAndParams := strings.SplitN(remaining, "?", 2)
	// hysteria2 links commonly include a trailing "/" before the query string.
	hostPort := strings.SplitN(hostPortAndParams[0], "/", 2)[0]
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, fmt.Errorf("invalid host:port: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("invalid port: %v", err)
	}

	cfg := &ProxyConfig{
		Protocol:   protocol,
		Credential: credential,
		Address:    host,
		Port:       port,
		Params:     make(map[string]string),
	}

	if len(hostPortAndParams) > 1 {
		paramsPart := hostPortAndParams[1]
		paramsAndName := strings.SplitN(paramsPart, "#", 2)
		parsed, err := url.ParseQuery(paramsAndName[0])
		if err != nil {
			return nil, fmt.Errorf("invalid query params: %v", err)
		}
		for k, v := range parsed {
			if len(v) > 0 {
				cfg.Params[k] = v[0]
			}
		}
	}
	return cfg, nil
}

// paramAlias reads params[name], falling back to params[alias] if the primary key is absent.
// Used for link params where this client's naming (mirroring Xray's own JSON config field
// names) differs from the short names some panels — e.g. 3x-ui uses "ech"/"pcs" — put in
// their generated share links, so links copy-pasted from either source work unmodified.
func paramAlias(params map[string]string, name, alias string) string {
	if v := params[name]; v != "" {
		return v
	}
	return params[alias]
}

// firstParam returns the first non-empty value among the given keys, in order.
func firstParam(params map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := params[k]; v != "" {
			return v
		}
	}
	return ""
}

// applyECHParams adds Encrypted Client Hello settings to a tlsSettings map from the
// echConfigList link param ("ech" is accepted as an alias, matching 3x-ui's share links;
// the old echForceQuery param was removed upstream and is ignored). echConfigList is either a raw base64-encoded ECHConfigList
// fetched out of band, or a DNS-query spec ("dnsserver" or "domain+dnsserver", e.g.
// "udp://1.1.1.1" or "cloudflare-ech.com+https://1.1.1.1/dns-query") that Xray resolves itself
// at connect time, querying the tlsSettings serverName if no domain is given.
func applyECHParams(tlsSettings map[string]any, params map[string]string) {
	v := paramAlias(params, "echConfigList", "ech")
	if v == "" {
		return
	}
	tlsSettings["echConfigList"] = v
}

// buildOutbound builds a single outbound map (vless or trojan) for use in Xray config.
// Hysteria2 is handled separately by buildHysteriaOutbound since it uses a dedicated
// QUIC-based transport instead of the ws/grpc/xhttp transports vless/trojan share.
func buildOutbound(cfg *ProxyConfig, tag string, muxConcurrency int) map[string]any {
	if cfg.Protocol == "hysteria2" {
		return buildHysteriaOutbound(cfg, tag)
	}

	security := cfg.Params["security"]
	if security == "" {
		security = "tls"
	}
	streamSettings := map[string]any{
		"network": cfg.Params["type"],
	}
	if cfg.Params["type"] == "" {
		streamSettings["network"] = "tcp"
	}

	sni := cfg.Params["sni"]
	if sni == "" {
		sni = cfg.Address
	}

	switch security {
	case "tls":
		streamSettings["security"] = "tls"
		tlsSettings := map[string]any{
			"serverName":  sni,
			"fingerprint": cfg.Params["fp"],
		}
		if alpn := cfg.Params["alpn"]; alpn != "" {
			tlsSettings["alpn"] = strings.Split(alpn, ",")
		}
		if v := paramAlias(cfg.Params, "pinnedPeerCertSha256", "pcs"); v != "" {
			tlsSettings["pinnedPeerCertSha256"] = v
		}
		if v := paramAlias(cfg.Params, "verifyPeerCertByName", "vcn"); v != "" {
			tlsSettings["verifyPeerCertByName"] = v
		}
		applyECHParams(tlsSettings, cfg.Params)
		streamSettings["tlsSettings"] = tlsSettings
	case "reality":
		streamSettings["security"] = "reality"
		realitySettings := map[string]any{
			"serverName":  sni,
			"fingerprint": cfg.Params["fp"],
			"publicKey":   cfg.Params["pbk"],
			"shortId":     cfg.Params["sid"],
		}
		if spx := cfg.Params["spx"]; spx != "" {
			realitySettings["spiderX"] = spx
		}
		// pqv is REALITY's post-quantum ML-DSA-65 verification key (3x-ui's param name).
		if v := paramAlias(cfg.Params, "mldsa65Verify", "pqv"); v != "" {
			realitySettings["mldsa65Verify"] = v
		}
		streamSettings["realitySettings"] = realitySettings
	}

	// parseHeaders decodes a JSON headers object from a URL param (e.g. headers={"X-Foo":"bar"}).
	parseHeaders := func(raw string) map[string]string {
		var h map[string]string
		_ = json.Unmarshal([]byte(raw), &h)
		return h
	}

	switch cfg.Params["type"] {
	case "ws":
		ws := map[string]any{}
		if v := cfg.Params["path"]; v != "" {
			ws["path"] = v
		}
		if v := cfg.Params["host"]; v != "" {
			ws["host"] = v
		}
		if v := cfg.Params["headers"]; v != "" {
			if h := parseHeaders(v); len(h) > 0 {
				ws["headers"] = h
			}
		}
		streamSettings["wsSettings"] = ws

	case "grpc":
		grpc := map[string]any{
			"serviceName": cfg.Params["serviceName"],
		}
		if v := cfg.Params["authority"]; v != "" {
			grpc["authority"] = v
		}
		// multiMode=1/true is this client's own naming; mode=multi is what 3x-ui puts
		// in its generated links, so both are accepted.
		if v := cfg.Params["multiMode"]; v == "1" || v == "true" || strings.EqualFold(cfg.Params["mode"], "multi") {
			grpc["multiMode"] = true
		}
		streamSettings["grpcSettings"] = grpc

	case "httpupgrade":
		hu := map[string]any{}
		if v := cfg.Params["path"]; v != "" {
			hu["path"] = v
		}
		if v := cfg.Params["host"]; v != "" {
			hu["host"] = v
		}
		if v := cfg.Params["headers"]; v != "" {
			if h := parseHeaders(v); len(h) > 0 {
				hu["headers"] = h
			}
		}
		streamSettings["httpupgradeSettings"] = hu

	case "xhttp", "splithttp":
		xhttp := map[string]any{}
		if v := cfg.Params["path"]; v != "" {
			xhttp["path"] = v
		}
		if v := cfg.Params["host"]; v != "" {
			xhttp["host"] = v
		}
		if v := cfg.Params["mode"]; v != "" {
			xhttp["mode"] = v
		}
		if v := cfg.Params["headers"]; v != "" {
			if h := parseHeaders(v); len(h) > 0 {
				xhttp["headers"] = h
			}
		}
		if extra := cfg.Params["extra"]; extra != "" {
			var extraMap map[string]any
			if err := json.Unmarshal([]byte(extra), &extraMap); err == nil {
				for k, v := range extraMap {
					xhttp[k] = v
				}
				// Upstream renamed session* to sessionID*; links generated by older panels
				// still carry the old names, which Xray would now silently ignore.
				for oldKey, newKey := range map[string]string{"sessionPlacement": "sessionIDPlacement", "sessionKey": "sessionIDKey"} {
					if v, ok := xhttp[oldKey]; ok {
						if _, exists := xhttp[newKey]; !exists {
							xhttp[newKey] = v
						}
						delete(xhttp, oldKey)
					}
				}
				// Xray stopped forcing a trailing "/" on the path once neither sessionID nor
				// seq is placed in it, but servers before v26.7.11 still prefix-match the
				// request against "<path>/" and would 404. Newer servers accept both forms.
				offPath := func(v any) bool {
					s, _ := v.(string)
					return s != "" && s != "path"
				}
				if offPath(xhttp["sessionIDPlacement"]) && offPath(xhttp["seqPlacement"]) {
					if p, _ := xhttp["path"].(string); p != "" {
						base, query, hasQuery := strings.Cut(p, "?")
						if !strings.HasSuffix(base, "/") {
							p = base + "/"
							if hasQuery {
								p += "?" + query
							}
							xhttp["path"] = p
						}
					}
				}
			}
		}
		streamSettings["xhttpSettings"] = xhttp

	case "kcp", "mkcp":
		kcp := map[string]any{}
		setUintParam(kcp, "mtu", cfg.Params["mtu"])
		setUintParam(kcp, "tti", cfg.Params["tti"])
		setUintParam(kcp, "uplinkCapacity", cfg.Params["uplinkCapacity"])
		setUintParam(kcp, "downlinkCapacity", cfg.Params["downlinkCapacity"])
		setUintParam(kcp, "cwndMultiplier", cfg.Params["cwndMultiplier"])
		setUintParam(kcp, "maxSendingWindow", cfg.Params["maxSendingWindow"])
		streamSettings["kcpSettings"] = kcp
		if fm := buildKcpFinalMask(cfg.Params); fm != nil {
			streamSettings["finalmask"] = fm
		}

	case "tcp", "":
		// headerType=http disguises the raw TCP stream as plaintext HTTP (fake request
		// line + headers) — the classic TCP camouflage mode, as generated e.g. by 3x-ui.
		if strings.EqualFold(cfg.Params["headerType"], "http") {
			path := cfg.Params["path"]
			if path == "" {
				path = "/"
			}
			request := map[string]any{
				"version": "1.1",
				"method":  "GET",
				"path":    strings.Split(path, ","),
			}
			if host := cfg.Params["host"]; host != "" {
				request["headers"] = map[string]any{"Host": strings.Split(host, ",")}
			}
			streamSettings["tcpSettings"] = map[string]any{
				"header": map[string]any{
					"type":    "http",
					"request": request,
				},
			}
		}
	}

	// fm=<url-encoded JSON> is a raw Xray "finalmask" passthrough available on any transport
	// (TCP fragment/sudoku/header-custom masks included), not just Hysteria2/mKCP — matches
	// 3x-ui, which attaches it to every stream type. Skipped if the network-specific case
	// above (mKCP) already built its own finalmask from fm=/obfs=/etc.
	if _, exists := streamSettings["finalmask"]; !exists {
		if fm := parseFinalMaskJSON(cfg.Params["fm"]); fm != nil {
			streamSettings["finalmask"] = fm
		}
	}
	applyFragment(streamSettings, cfg)
	applyNoise(streamSettings, cfg)
	applySockopt(streamSettings, cfg)
	applyResolveStrategy(streamSettings, cfg)

	var settings map[string]any
	if cfg.Protocol == "trojan" {
		settings = map[string]any{
			"servers": []any{
				map[string]any{
					"address":  cfg.Address,
					"port":     cfg.Port,
					"password": cfg.Credential,
				},
			},
		}
	} else {
		// Xray's VLESS outbound rejects the whole config at startup if "encryption" isn't
		// exactly "none" (or a valid post-quantum ML-KEM string), so default it here rather
		// than let a link that omits the param (in practice, essentially none do) crash the
		// whole client at boot.
		encryption := cfg.Params["encryption"]
		if encryption == "" {
			encryption = "none"
		}
		settings = map[string]any{
			"vnext": []any{
				map[string]any{
					"address": cfg.Address,
					"port":    cfg.Port,
					"users": []any{
						map[string]any{
							"id":         cfg.Credential,
							"encryption": encryption,
							"flow":       cfg.Params["flow"],
						},
					},
				},
			},
		}
	}

	out := map[string]any{
		"tag":            tag,
		"protocol":       cfg.Protocol,
		"settings":       settings,
		"streamSettings": streamSettings,
	}
	if muxConcurrency > 0 {
		out["mux"] = map[string]any{
			"enabled":     true,
			"concurrency": muxConcurrency,
		}
	}
	return out
}

// buildHysteriaOutbound builds a Hysteria2 outbound. Unlike vless/trojan it doesn't use the
// ws/grpc/xhttp transports — Hysteria2 is a self-contained QUIC protocol (network "hysteria")
// that always runs over TLS. Supports auth, SNI/ALPN/cert pinning, Salamander obfuscation
// (obfs=salamander&obfs-password=...), and congestion/bandwidth tuning (up=/down=/congestion=).
func buildHysteriaOutbound(cfg *ProxyConfig, tag string) map[string]any {
	sni := cfg.Params["sni"]
	if sni == "" {
		sni = cfg.Address
	}

	tlsSettings := map[string]any{
		"serverName": sni,
	}
	if alpn := cfg.Params["alpn"]; alpn != "" {
		tlsSettings["alpn"] = strings.Split(alpn, ",")
	}
	// Hysteria2 links commonly carry the pin as "pinSHA256" (the original hysteria2 URI
	// scheme's name for it) rather than "pcs" like other protocols' 3x-ui-generated links.
	if v := firstParam(cfg.Params, "pinnedPeerCertSha256", "pcs", "pinSHA256"); v != "" {
		tlsSettings["pinnedPeerCertSha256"] = v
	}
	if v := paramAlias(cfg.Params, "verifyPeerCertByName", "vcn"); v != "" {
		tlsSettings["verifyPeerCertByName"] = v
	}
	applyECHParams(tlsSettings, cfg.Params)

	streamSettings := map[string]any{
		"network":     "hysteria",
		"security":    "tls",
		"tlsSettings": tlsSettings,
		"hysteriaSettings": map[string]any{
			"version": 2,
			"auth":    cfg.Credential,
		},
	}
	if fm := buildHysteriaFinalMask(cfg.Params); fm != nil {
		streamSettings["finalmask"] = fm
	}
	applyNoise(streamSettings, cfg)
	applyResolveStrategy(streamSettings, cfg)

	return map[string]any{
		"tag":      tag,
		"protocol": "hysteria",
		"settings": map[string]any{
			"version": 2,
			"address": cfg.Address,
			"port":    cfg.Port,
		},
		"streamSettings": streamSettings,
	}
}

// buildHysteriaFinalMask builds the optional Hysteria2 "finalmask" stream-settings block from
// link params: obfs/obfs-password (Salamander UDP obfuscation) and up/down/congestion (QUIC
// congestion control). Returns nil if none of these params are set, leaving Xray's defaults.
func buildHysteriaFinalMask(params map[string]string) map[string]any {
	// fm=<url-encoded JSON> is a raw passthrough for the whole finalmask block — the same
	// escape hatch xhttp's "extra" param provides, but for Hysteria2/QUIC tuning (matches
	// the convention used by panels like 3x-ui for anything beyond basic Salamander/bandwidth:
	// gecko obfuscation, UDP port hopping, receive windows, etc.). Whatever it defines is
	// treated as authoritative; the simpler obfs=/up=/down=/congestion= params below only
	// fill in the "udp"/"quicParams" sub-blocks it left unset.
	fm := parseFinalMaskJSON(params["fm"])

	// "gecko" (as generated by e.g. 3x-ui) is Salamander with an extra packetSize padding
	// range. Links don't carry that range in a standard param, so gecko is mapped to plain
	// salamander here; pass the full mask via fm= (salamander's "packetSize") to get it.
	obfs := strings.ToLower(params["obfs"])
	if obfs == "salamander" || obfs == "gecko" {
		if fm == nil {
			fm = map[string]any{}
		}
		if _, exists := fm["udp"]; !exists {
			password := firstParam(params, "obfs-password", "obfs_password", "obfsPassword")
			fm["udp"] = []any{
				map[string]any{
					"type":     "salamander",
					"settings": map[string]any{"password": password},
				},
			}
		}
	}

	// mport=<port or range> enables UDP port hopping (matches 3x-ui's own param name) via the
	// "udphop" UDP mask; interval mirrors the default 3x-ui itself writes when generating this
	// parameter. Skipped if fm= already brings its own udphop mask.
	if mport := params["mport"]; mport != "" {
		if fm == nil {
			fm = map[string]any{}
		}
		udp, _ := fm["udp"].([]any)
		if !hasMask(udp, "udphop") {
			fm["udp"] = appendUDPHop(udp, mport, "5-10")
		}
	}

	up, down, congestion := params["up"], params["down"], params["congestion"]
	if up != "" || down != "" || congestion != "" {
		if fm == nil {
			fm = map[string]any{}
		}
		if _, exists := fm["quicParams"]; !exists {
			quicParams := map[string]any{}
			if congestion != "" {
				quicParams["congestion"] = strings.ToLower(congestion)
			} else {
				// Hysteria2's whole design point is client-declared bandwidth caps driving
				// Brutal congestion control, so default to "brutal" whenever up/down is set.
				quicParams["congestion"] = "brutal"
			}
			if up != "" {
				quicParams["brutalUp"] = normalizeBandwidth(up)
			}
			if down != "" {
				quicParams["brutalDown"] = normalizeBandwidth(down)
			}
			fm["quicParams"] = quicParams
		}
	}

	return fm
}

// hasMask reports whether a finalmask "tcp"/"udp" mask list contains a mask of the given type.
func hasMask(masks []any, maskType string) bool {
	for _, m := range masks {
		if mm, ok := m.(map[string]any); ok && strings.EqualFold(fmt.Sprint(mm["type"]), maskType) {
			return true
		}
	}
	return false
}

// appendUDPHop returns udp with a "udphop" mask added at the end. udphop opens the socket itself,
// so it has to sit right on it, and xray-core reverses the "udp" list (finalmask.NewFinalMask):
// that's the last entry in the JSON. Put anywhere else, every dial fails with
// "incorrect index: N *udphop.Config". Mode hops both the local socket and the remote port on
// every interval, matching Hysteria2's own port hopping.
func appendUDPHop(udp []any, ports, interval any) []any {
	hop := map[string]any{
		"type": "udphop",
		"settings": map[string]any{
			"mode":        "intervalLocal,intervalRemote",
			"remotePorts": ports,
			"interval":    interval,
		},
	}
	return append(slices.Clone(udp), hop)
}

// normalizeBandwidth accepts a bare number (interpreted as Mbps, matching the convention used
// by hysteria2:// up=/down= params in the wild) or a value with an explicit unit (e.g. "500kbps")
// and returns a string in the form Xray's Bandwidth type parses.
func normalizeBandwidth(v string) string {
	v = strings.TrimSpace(v)
	if _, err := strconv.ParseFloat(v, 64); err == nil {
		return v + "mbps"
	}
	return v
}

// setUintParam parses raw as an unsigned integer and sets m[key] if it's valid, leaving m
// untouched (so Xray falls back to its own default) when raw is empty or unparseable.
func setUintParam(m map[string]any, key, raw string) {
	if raw == "" {
		return
	}
	if v, err := strconv.ParseUint(raw, 10, 32); err == nil {
		m[key] = v
	}
}

// buildKcpFinalMask builds the optional mKCP "finalmask" stream-settings block from link
// params. mKCP's old built-in header camouflage and seed-based obfuscation were removed
// upstream in favor of finalmask masks, so:
//   - headerType=dns|dtls|srtp|utp|wechat|wireguard picks a UDP camouflage mask that makes
//     the traffic look like that protocol (matches the old mKCP "header type" convention)
//   - seed=<password> is the closest replacement for the old seed-based obfuscation (AES-128-GCM)
//
// Both map to Xray's "mkcp-legacy" mask ({"header": ...} or {"value": <password>}).
//
// As with Hysteria2's finalmask, fm=<url-encoded JSON> is a raw passthrough that takes
// priority over both — it's authoritative for whichever sub-blocks it defines.
func buildKcpFinalMask(params map[string]string) map[string]any {
	fm := parseFinalMaskJSON(params["fm"])

	if ht := strings.ToLower(params["headerType"]); ht != "" && ht != "none" {
		switch ht {
		case "dns", "dtls", "srtp", "utp", "wechat", "wireguard":
			if fm == nil {
				fm = map[string]any{}
			}
			if _, exists := fm["udp"]; !exists {
				fm["udp"] = []any{map[string]any{"type": "mkcp-legacy", "settings": map[string]any{"header": ht}}}
			}
		}
	}

	if seed := params["seed"]; seed != "" {
		if fm == nil {
			fm = map[string]any{}
		}
		if _, exists := fm["udp"]; !exists {
			fm["udp"] = []any{
				map[string]any{
					"type":     "mkcp-legacy",
					"settings": map[string]any{"value": seed},
				},
			}
		}
	}

	return fm
}

// parseRouteSpec splits a comma-separated routing match spec (e.g. "geosite:cn,geoip:cn,geoip:private")
// into the "domain" and "ip" arrays used by an Xray field routing rule. "geoip:" entries and literal
// IPs/CIDRs go to ip[]; everything else (geosite:, domain:, full:, regexp:, keyword:, or a bare domain)
// goes to domain[]. Requires geoip.dat/geosite.dat to be reachable via -assets-path (XRAY_LOCATION_ASSET).
// The two arrays must not share one Xray rule: conditions inside a rule are ANDed, so a mixed
// list would only match a domain whose IP is also in the ip list (see buildGeoRouting).
func parseRouteSpec(spec string) (domains []string, ips []string) {
	for entry := range strings.SplitSeq(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "geoip:") {
			ips = append(ips, entry)
			continue
		}
		if _, _, err := net.ParseCIDR(entry); err == nil {
			ips = append(ips, entry)
			continue
		}
		if net.ParseIP(entry) != nil {
			ips = append(ips, entry)
			continue
		}
		domains = append(domains, entry)
	}
	return domains, ips
}

// Tags for the -dpi-socks route. Like "bypass-out" below, the outbound tag must not start with
// "direct", "local" or "proxy" (balancer selectors match by prefix). The rules carry a ruleTag
// so watchDPIRoute can drop them from the live router while the DPI path is unreachable.
const (
	dpiOutboundTag = "dpi-out"
	dpiRuleTag     = "dpi-route"
	dpiQUICRuleTag = "dpi-route-quic"
	// Xray rejects a repeated non-empty ruleTag, so the ip half of a rule split by
	// buildGeoRouting gets its own tag.
	dpiIPRuleTag     = "dpi-route-ip"
	dpiQUICIPRuleTag = "dpi-route-quic-ip"
)

// isDPIRuleTag reports whether tag belongs to a DPI rule: one of -route-dpi or of a -routing "dpi"
// rule (see dpiRouteTagPrefix).
func isDPIRuleTag(tag string) bool {
	return tag == dpiRuleTag || strings.HasPrefix(tag, dpiRouteTagPrefix)
}

// defaultRouteDPI is what -dpi-socks routes when -route-dpi is empty: YouTube and Discord, as plain domains
// so it works without geosite.dat.
const defaultRouteDPI = "domain:youtube.com,domain:youtu.be,domain:googlevideo.com,domain:ytimg.com,domain:ggpht.com,domain:youtube-nocookie.com,domain:youtubei.googleapis.com," +
	"domain:discord.com,domain:discord.gg,domain:discord.media,domain:discordapp.com,domain:discordapp.net,domain:discordcdn.com,domain:discord.co,domain:discord.dev,domain:discord.gift,domain:discord.new,domain:discordstatus.com,domain:dis.gd"

// buildGeoRouting builds the optional freedom ("bypass-out") and blackhole ("block-out") outbounds
// plus their routing rules for -route-direct/-route-block, and with dpiSocks set, the SOCKS5
// outbound ("dpi-out") and rules for -route-dpi. Block rules are returned first so a blocked entry
// wins even when it also falls under a broader routed category, then the DPI rules (UDP 443 to
// block-out, so QUIC can't slip past the DPI bypass and clients fall back to TCP, then the rest to
// dpi-out), then direct rules. The returned domainStrategy is "IPIfNonMatch" if any "ip" rule was
// produced (domains are only resolved to IP for geoip matching when that's needed), otherwise "AsIs".
//
// Entries of one list are alternatives (OR), but Xray ANDs the conditions inside a single rule: one
// rule with both "domain" and "ip" would only match a sniffed domain whose IP is also in the ip list,
// and never a bare-IP connection. So each list becomes up to two rules with the same outboundTag, one
// with only "domain" and one with only "ip" (an empty half is omitted).
//
// The freedom outbound is deliberately NOT tagged "direct-out": Xray's balancer selector
// matching is prefix-based (strings.HasPrefix, see app/proxyman/outbound.Manager.Select), so a
// dual-route balancer selecting on "direct" (main.go's "direct" outbound tag) would also match
// "direct-out" and fold this unencrypted, untunneled freedom outbound into its candidate pool.
// Since a raw connection almost always pings faster than one through the tunnel, leastping would
// then route ALL general traffic (not just -route-direct's own explicit rule) through it —
// silently bypassing the tunnel entirely. "bypass-out" shares no prefix with "direct"/"local".
func buildGeoRouting(routeDirect, routeBlock, dpiSocks, routeDPI string) (outbounds []any, rules []any, domainStrategy string) {
	return buildGeoRoutingTagged(defaultGeoTags, routeDirect, routeBlock, dpiSocks, routeDPI)
}

// geoRoutingTags names the outbounds buildGeoRoutingTagged creates.
type geoRoutingTags struct {
	block, dpi, bypass string
}

// defaultGeoTags are the outbound tags of the link/WireGuard/SOCKS5 modes.
var defaultGeoTags = geoRoutingTags{block: "block-out", dpi: dpiOutboundTag, bypass: "bypass-out"}

// buildGeoRoutingTagged is buildGeoRouting with the outbound tags taken from tags.
func buildGeoRoutingTagged(tags geoRoutingTags, routeDirect, routeBlock, dpiSocks, routeDPI string) (outbounds []any, rules []any, domainStrategy string) {
	domainStrategy = "AsIs"
	// match returns the domain rule and the ip rule for spec; either is nil when it has no entries.
	match := func(spec string) (domainRule, ipRule map[string]any) {
		domains, ips := parseRouteSpec(spec)
		if len(domains) > 0 {
			domainRule = map[string]any{"type": "field", "domain": domains}
		}
		if len(ips) > 0 {
			ipRule = map[string]any{"type": "field", "ip": ips}
			// Domains only need resolving to check them against an "ip" rule, so only
			// switch away from the AsIs default when a rule actually has one.
			domainStrategy = "IPIfNonMatch"
		}
		return domainRule, ipRule
	}
	simple := func(tag, protocol string) map[string]any {
		return map[string]any{"tag": tag, "protocol": protocol, "settings": map[string]any{}}
	}

	hasBlockOut := false
	if d, ip := match(routeBlock); d != nil || ip != nil {
		for _, rule := range []map[string]any{d, ip} {
			if rule != nil {
				rule["outboundTag"] = tags.block
				rules = append(rules, rule)
			}
		}
		outbounds = append(outbounds, simple(tags.block, "blackhole"))
		hasBlockOut = true
	}
	if dpiSocks != "" {
		if d, ip := match(routeDPI); d != nil || ip != nil {
			// QUIC rules first, then the rest; the ip halves carry their own ruleTags.
			var quics, plains []map[string]any
			for _, half := range []struct {
				rule         map[string]any
				tag, quicTag string
			}{{d, dpiRuleTag, dpiQUICRuleTag}, {ip, dpiIPRuleTag, dpiQUICIPRuleTag}} {
				if half.rule == nil {
					continue
				}
				quic := maps.Clone(half.rule)
				quic["network"] = "udp"
				quic["port"] = 443
				quic["outboundTag"] = tags.block
				quic["ruleTag"] = half.quicTag
				half.rule["outboundTag"] = tags.dpi
				half.rule["ruleTag"] = half.tag
				quics = append(quics, quic)
				plains = append(plains, half.rule)
			}
			for _, r := range append(quics, plains...) {
				rules = append(rules, r)
			}
			if !hasBlockOut {
				outbounds = append(outbounds, simple(tags.block, "blackhole"))
			}
			outbounds = append(outbounds, buildSocks5Outbound(tags.dpi, dpiSocks, "", ""))
		}
	}
	if d, ip := match(routeDirect); d != nil || ip != nil {
		for _, rule := range []map[string]any{d, ip} {
			if rule != nil {
				rule["outboundTag"] = tags.bypass
				rules = append(rules, rule)
			}
		}
		outbounds = append(outbounds, simple(tags.bypass, "freedom"))
	}
	return outbounds, rules, domainStrategy
}

// parseFinalMaskJSON decodes a raw fm=<url-encoded JSON> value (Xray's "finalmask" block,
// passed through verbatim) into a generic map, or returns nil if raw is empty or invalid.
func parseFinalMaskJSON(raw string) map[string]any {
	if raw == "" {
		return nil
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil
	}
	migrateLegacyFinalMask(parsed)
	return parsed
}

// migrateLegacyFinalMask rewrites finalmask pieces that older panels still put in fm= but
// current Xray no longer accepts: the header-<name>/mkcp-original/mkcp-aes128gcm UDP masks
// (now all "mkcp-legacy") and quicParams.udpHop (now the "udphop" UDP mask).
func migrateLegacyFinalMask(fm map[string]any) {
	udp, _ := fm["udp"].([]any)
	for _, m := range udp {
		mask, ok := m.(map[string]any)
		if !ok {
			continue
		}
		settings, _ := mask["settings"].(map[string]any)
		t := strings.ToLower(fmt.Sprint(mask["type"]))
		switch {
		case t == "mkcp-original":
			mask["type"], mask["settings"] = "mkcp-legacy", map[string]any{}
		case t == "mkcp-aes128gcm":
			mask["type"], mask["settings"] = "mkcp-legacy", map[string]any{"value": settings["password"]}
		case strings.HasPrefix(t, "header-") && t != "header-custom":
			legacy := map[string]any{"header": strings.TrimPrefix(t, "header-")}
			if d, ok := settings["domain"]; ok {
				legacy["value"] = d
			}
			mask["type"], mask["settings"] = "mkcp-legacy", legacy
		}
	}

	if qp, ok := fm["quicParams"].(map[string]any); ok {
		if hop, ok := qp["udpHop"].(map[string]any); ok {
			delete(qp, "udpHop")
			// Drop a now-empty quicParams so up=/down=/congestion= can still fill it in.
			if len(qp) == 0 {
				delete(fm, "quicParams")
			}
			if !hasMask(udp, "udphop") {
				interval, ok := hop["interval"]
				if !ok {
					interval = 30 // old quicParams.udpHop default
				}
				udp = appendUDPHop(udp, hop["ports"], interval)
			}
		}
	}
	if len(udp) > 0 {
		fm["udp"] = udp
	}
}

// buildSocks5Outbound builds a plain SOCKS5 outbound (no protocol wrapping) pointed at
// localSocks5, used both as an alternate route in the load-balancer mode and as the
// underlying dial target in -socks5-chain mode.
func buildSocks5Outbound(tag, localSocks5, localSocks5User, localSocks5Pass string) map[string]any {
	host, portStr, _ := net.SplitHostPort(localSocks5)
	port, _ := strconv.Atoi(portStr)
	serverSettings := map[string]any{"address": host, "port": port}
	if localSocks5User != "" || localSocks5Pass != "" {
		serverSettings["users"] = []any{
			map[string]any{"user": localSocks5User, "pass": localSocks5Pass},
		}
	}
	return map[string]any{
		"tag":      tag,
		"protocol": "socks",
		"settings": map[string]any{
			"servers": []any{serverSettings},
			"version": "5",
		},
	}
}

// setDialerProxy points an outbound's streamSettings.sockopt.dialerProxy at tag, so its
// underlying connection is dialed through that other tagged outbound instead of directly.
// Other sockopt fields already set (e.g. tcpUserTimeout) are kept.
func setDialerProxy(outbound map[string]any, tag string) {
	streamSettings, _ := outbound["streamSettings"].(map[string]any)
	if streamSettings == nil {
		streamSettings = map[string]any{}
		outbound["streamSettings"] = streamSettings
	}
	sockopt, _ := streamSettings["sockopt"].(map[string]any)
	if sockopt == nil {
		sockopt = map[string]any{}
		streamSettings["sockopt"] = sockopt
	}
	sockopt["dialerProxy"] = tag
}

// Generate Xray configuration. When len(cfgs) > 1, enables load balancing with health checks.
// resolve, if set, is -server-resolve-doh for the cfgs that have a ResolveStrategy.
func buildXrayConfig(cfgs []*ProxyConfig, localSocks5, localSocks5User, localSocks5Pass, listenAddr, httpAddr string, dns []string, dnsQueryStrategy string, debug bool, hcInterval, muxConcurrency int, authUser, authPass string, route routeSpec, hcDestination string, fakeDNS, socks5Chain, chainDualRoute bool, resolve *serverResolve) ([]byte, error) {
	logLevel := "error"
	logAccess := "none"
	if debug {
		logLevel = "debug"
		logAccess = ""
	}

	// Inbounds
	inbounds := buildInbounds(listenAddr, httpAddr, authUser, authPass, fakeDNS)

	// Outbounds
	var outbounds []any
	var tags []string
	if socks5Chain && chainDualRoute {
		// Same destination (cfgs[0]), two dial paths: "direct" connects straight to it and is
		// preferred by the balancer below; "local" is the same proxy config but chained through
		// localSocks5 via dialerProxy, used as a fallback if the direct path is unreachable.
		tags = []string{"local", "direct"}
		// The chained route goes through the local SOCKS5 hop, which needs no fragmentation or
		// noise, and the hop resolves the server's address itself.
		localCfg := *cfgs[0]
		localCfg.Fragment = nil
		localCfg.Noise = nil
		localCfg.ResolveStrategy = ""
		localOutbound := buildOutbound(&localCfg, "local", muxConcurrency)
		setDialerProxy(localOutbound, "socks5-chain-out")
		outbounds = append(outbounds,
			localOutbound,
			buildOutbound(cfgs[0], "direct", muxConcurrency),
			buildSocks5Outbound("socks5-chain-out", localSocks5, localSocks5User, localSocks5Pass),
		)
	} else if socks5Chain {
		// VLESS/Trojan-over-SOCKS5: the proxy protocol itself dials through localSocks5
		// (via streamSettings.sockopt.dialerProxy) instead of treating it as an alternate
		// route, so a local upstream (Tor, another VPN's local proxy, etc.) becomes the
		// transport hop the real proxy server is reached through.
		proxyOutbound := buildOutbound(cfgs[0], "proxy", muxConcurrency)
		setDialerProxy(proxyOutbound, "socks5-chain-out")
		outbounds = []any{proxyOutbound, buildSocks5Outbound("socks5-chain-out", localSocks5, localSocks5User, localSocks5Pass)}
	} else if localSocks5 != "" {
		tags = []string{"local", "direct"}
		outbounds = append(outbounds, buildSocks5Outbound("local", localSocks5, localSocks5User, localSocks5Pass))
		// cfgs[0] is the direct proxy config
		outbounds = append(outbounds, buildOutbound(cfgs[0], "direct", muxConcurrency))
	} else if len(cfgs) == 1 {
		outbounds = []any{buildOutbound(cfgs[0], "proxy", muxConcurrency)}
	} else {
		tags = []string{"local", "direct"}
		for i, cfg := range cfgs {
			outbounds = append(outbounds, buildOutbound(cfg, tags[i], muxConcurrency))
		}
	}

	var finalDNS = dns
	if localSocks5 != "" && !socks5Chain {
		var tcpDNS []string
		for _, d := range dns {
			tcpDNS = append(tcpDNS, "tcp://"+d)
		}
		finalDNS = tcpDNS
	}
	finalDNS = withFakeDNS(finalDNS, fakeDNS)
	dnsOut, dnsRule := dnsHijack()
	outbounds = append(outbounds, dnsOut)

	// The tunnel's traffic goes to the balancer when there are two routes, else to "proxy".
	proxyTarget := map[string]any{"outboundTag": "proxy"}
	if len(tags) > 1 {
		proxyTarget = map[string]any{"balancerTag": "balancer"}
	}
	rt := route.build(proxyTarget)
	outbounds = append(outbounds, rt.outbounds...)
	domainStrategy := rt.domainStrategy

	configJSON := map[string]any{
		"log":   map[string]any{"loglevel": logLevel, "access": logAccess},
		"stats": map[string]any{},
		"dns":   rt.dns(finalDNS, dnsQueryStrategy),
		"policy": map[string]any{
			"system": map[string]any{
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
	}

	routingRules := append([]any{dnsRule}, rt.rules...)
	routingRules = append(routingRules, rt.final)

	// Add load balancer with health-check-based selection when two configs are provided.
	if len(tags) > 1 {
		configJSON["burstObservatory"] = map[string]any{
			"subjectSelector": tags,
			"pingConfig": map[string]any{
				"destination": hcDestination,
				"interval":    fmt.Sprintf("%ds", hcInterval),
				"sampling":    3,
				"timeout":     "5s",
			},
		}
		configJSON["routing"] = map[string]any{
			"domainStrategy": domainStrategy,
			"balancers": []any{
				map[string]any{
					"tag":         "balancer",
					"selector":    []string{"direct"},
					"strategy":    map[string]any{"type": "leastping"},
					"fallbackTag": "local",
				},
			},
		}
	}

	if r, ok := configJSON["routing"].(map[string]any); ok {
		r["rules"] = routingRules
	} else {
		configJSON["routing"] = map[string]any{
			"domainStrategy": domainStrategy,
			"rules":          routingRules,
		}
	}
	// -link mode warms the lookup up (newServerWarmup), which needs the longer timeout.
	applyServerResolve(configJSON, resolve, resolveDomains(cfgs), serverResolveWarmupMs)

	return json.MarshalIndent(configJSON, "", "  ")
}

// Generate Xray configuration for a standalone SOCKS5 upstream proxy
func buildSocks5XrayConfig(localSocks5, localSocks5User, localSocks5Pass, listenAddr, httpAddr string, dns []string, dnsQueryStrategy string, debug bool, authUser, authPass string, route routeSpec, fakeDNS bool) ([]byte, error) {
	logLevel := "error"
	logAccess := "none"
	if debug {
		logLevel = "debug"
		logAccess = ""
	}

	// Inbounds
	inbounds := buildInbounds(listenAddr, httpAddr, authUser, authPass, fakeDNS)

	// Convert standard DNS IPs to TCP DNS to bypass UDP limitations
	var tcpDNS []string
	for _, d := range dns {
		tcpDNS = append(tcpDNS, "tcp://"+d)
	}
	tcpDNS = withFakeDNS(tcpDNS, fakeDNS)

	dnsOut, dnsRule := dnsHijack()
	outbounds := []any{
		buildSocks5Outbound("proxy", localSocks5, localSocks5User, localSocks5Pass),
		dnsOut,
	}
	rt := route.build(map[string]any{"outboundTag": "proxy"})
	outbounds = append(outbounds, rt.outbounds...)
	routingRules := append([]any{dnsRule}, rt.rules...)
	routingRules = append(routingRules, rt.final)

	configJSON := map[string]any{
		"log":   map[string]any{"loglevel": logLevel, "access": logAccess},
		"stats": map[string]any{},
		"dns":   rt.dns(tcpDNS, dnsQueryStrategy),
		"policy": map[string]any{
			"system": map[string]any{"statsOutboundUplink": true, "statsOutboundDownlink": true},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": rt.domainStrategy,
			"rules":          routingRules,
		},
	}
	return json.MarshalIndent(configJSON, "", "  ")
}

// dpiRouterConfigs returns the routing config Xray was started with (the -route-dpi rules in
// place) and a copy without those rules, for watchDPIRoute to switch between. The copy is a
// clone of the whole config, so balancers and every other field (a -xray-json config brings its
// own) stay as they are.
func dpiRouterConfigs(config *core.Config) (on, off *xserial.TypedMessage, err error) {
	for _, app := range config.App {
		inst, err := app.GetInstance()
		if err != nil {
			return nil, nil, err
		}
		rc, ok := inst.(*router.Config)
		if !ok {
			continue
		}
		without := proto.Clone(rc).(*router.Config)
		without.Rule = nil
		for _, rule := range rc.Rule {
			if !isDPIRuleTag(rule.RuleTag) {
				without.Rule = append(without.Rule, rule)
			}
		}
		return app, xserial.ToTypedMessage(without), nil
	}
	return nil, nil, errors.New("no routing config")
}

// probeDPI fetches checkURL through client and reports why it failed, if it did. Any 2xx/3xx
// response counts: for an https URL it means the TLS handshake with the real site went through.
func probeDPI(client *http.Client, checkURL string) error {
	resp, err := client.Get(checkURL)
	if err != nil {
		// Drop the `Get "<url>":` prefix, the URL is already in the startup log line.
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// watchDPIRoute probes checkURL through the -dpi-socks proxy every interval and keeps the
// -route-dpi rules in the live router only while the probe succeeds. Without them that traffic
// falls through to the default rule (the tunnel or the dual-route balancer), e.g. on whitelisted
// mobile networks where the site can't be reached directly at all. The router swaps its whole rule
// set atomically, so Xray keeps running and connections already open on either path are left alone.
// Xray starts with the rules in place; failThreshold consecutive failures take them out, and one
// success puts them back.
func watchDPIRoute(r routing.Router, socksAddr, checkURL string, interval time.Duration, on, off *xserial.TypedMessage) {
	const (
		failThreshold = 2
		retryDelay    = 5 * time.Second // recheck sooner after a first failure
	)
	client := &http.Client{
		Transport: &http.Transport{
			// socks5: the proxy resolves the host itself, like it would for Xray's dpi-out.
			Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: socksAddr}),
			// A fresh connection per probe, so it tests the path rather than an idle socket.
			DisableKeepAlives: true,
		},
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	active, reported, fails := true, false, 0
	for {
		err := probeDPI(client, checkURL)
		wait, want := interval, active
		if err == nil {
			fails, want = 0, true
		} else if fails++; fails >= failThreshold {
			want = false
		} else {
			wait = retryDelay
		}

		if want != active {
			cfg := off
			if want {
				cfg = on
			}
			if rerr := r.AddRule(cfg, false); rerr != nil {
				log.Printf("DPI route: failed to update routing: %v", rerr)
			} else {
				active, reported = want, false
			}
		}
		if !reported && want == active && (err == nil || fails >= failThreshold) {
			if active {
				log.Println("DPI route: available, routing via DPI bypass")
			} else {
				log.Printf("DPI route: unavailable (%v), routing through the tunnel", err)
			}
			reported = true
		}
		time.Sleep(wait)
	}
}

// runTestLinksMode validates the -test-* flags, opens the input of flagName (-test-links or
// -test-configs) and runs run (runLinkTests or runConfigTests) until it's done or SIGINT/SIGTERM
// arrives. Every other mode flag is ignored.
func runTestLinksMode(flagName, path, testURL string, timeoutSec, concurrency, rounds int, opts linkTestOptions, debug bool, run func(context.Context, io.Reader, int, linkTestOptions, bool) error) {
	if err := validateTestFlags(testURL, timeoutSec, concurrency, rounds); err != nil {
		log.Fatal(err)
	}
	opts.url = testURL
	opts.timeout = time.Duration(timeoutSec) * time.Second
	opts.rounds = rounds

	input := io.Reader(os.Stdin)
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			log.Fatalf("Failed to open %s file: %v", flagName, err)
		}
		defer f.Close()
		input = f
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, input, concurrency, opts, debug); err != nil {
		log.Fatal(err)
	}
}

// validateTestFlags checks the -test-* flags shared by -test-links and -test-configs.
func validateTestFlags(testURL string, timeoutSec, concurrency, rounds int) error {
	if u, err := url.Parse(testURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("Invalid -test-url %q: want an http:// or https:// URL", testURL)
	}
	if timeoutSec <= 0 {
		return fmt.Errorf("Invalid -test-timeout %d: must be positive", timeoutSec)
	}
	if concurrency <= 0 {
		return fmt.Errorf("Invalid -test-concurrency %d: must be positive", concurrency)
	}
	if rounds < minTestRounds || rounds > maxTestRounds {
		return fmt.Errorf("Invalid -test-rounds %d: must be %d to %d", rounds, minTestRounds, maxTestRounds)
	}
	return nil
}

// parseHostPort splits addr into a host and numeric port, exiting with a fatal error that
// names flagName if addr isn't a valid "host:port" or the port isn't numeric.
func parseHostPort(flagName, addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		log.Fatalf("Invalid %s %q: %v", flagName, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		log.Fatalf("Invalid port in %s %q: %v", flagName, addr, err)
	}
	return host, port
}

func main() {
	link := flag.String("link", "", "Proxy link: vless://, trojan://, or hysteria2:// (hy2://)")
	wgConfigPath := flag.String("wg", "", "Path to WireGuard .conf file (overridden by wg-* flags)")
	wgPrivateKey := flag.String("wg-private-key", "", "WireGuard private key")
	wgPublicKey := flag.String("wg-public-key", "", "WireGuard peer public key")
	wgPresharedKey := flag.String("wg-preshared-key", "", "WireGuard preshared key (optional)")
	wgEndpoint := flag.String("wg-endpoint", "", "WireGuard peer endpoint host:port")
	wgAddress := flag.String("wg-address", "", "WireGuard interface addresses, comma-separated (e.g. 10.0.0.2/32)")
	wgMTU := flag.Int("wg-mtu", 0, "WireGuard MTU (optional)")
	wgKeepAlive := flag.Int("wg-keepalive", 0, "WireGuard persistent keepalive in seconds (optional)")
	listen := flag.String("listen", "", "SOCKS5 proxy listen address ip:port (required)")
	httpSep := flag.String("http", "", "HTTP proxy listen address ip:port (optional)")
	dnsServers := flag.String("dns", "8.8.8.8,1.1.1.1", "Comma-separated DNS servers")
	dnsQueryStrategy := flag.String("dns-query-strategy", "", "Xray DNS query strategy: UseIP, UseIPv4 or UseIPv6 (empty = Xray's default, UseIP). Also applies to DNS answered through the SOCKS5 proxy, e.g. UseIPv4 returns no AAAA records")
	localAddress := flag.String("local-address", "", "Override proxy destination to this host:port (local/CDN route)")
	directAddress := flag.String("direct-address", "", "Direct server host:port; enables load balancing between local and direct routes")
	localSocks5 := flag.String("local-socks5", "", "Local SOCKS5 proxy ([user:pass@]host:port). Used as standalone upstream, or instead of the local route if -link and -direct-address are set")
	socks5Chain := flag.Bool("socks5-chain", false, "With -link and -local-socks5: dial the proxy link's own connection through -local-socks5 (VLESS/Trojan-over-SOCKS5) instead of treating it as an alternate route. Add -direct-address for a dual-route version (same server, direct preferred, chained fallback). Not supported for hysteria2")
	hcInterval := flag.Int("hc-interval", 30, "Load balancer health check interval in seconds")
	hcDestination := flag.String("hc-destination", "http://connectivitycheck.gstatic.com/generate_204", "URL probed by the load balancer's health check")
	muxConcurrency := flag.Int("mux", 0, "Enable Mux multiplexing with given concurrency (e.g. 8); 0 disables")
	debug := flag.Bool("debug", false, "Enable xray-core debug logging")
	statsSocket := flag.String("stats-socket", "", "Abstract Unix socket name for stats/status/check (Android/Linux only, e.g. vless-client)")
	proxyUser := flag.String("proxy-user", "", "SOCKS5/HTTP proxy username (optional)")
	proxyPass := flag.String("proxy-pass", "", "SOCKS5/HTTP proxy password (optional)")
	assetsPath := flag.String("assets-path", "", "Directory containing geoip.dat/geosite.dat, required for geosite:/geoip: entries in -route-direct/-route-block (sets XRAY_LOCATION_ASSET)")
	routeDirect := flag.String("route-direct", "", "Comma-separated match entries (geosite:name, geoip:name, plain domain, or CIDR) routed directly, bypassing the tunnel")
	routeBlock := flag.String("route-block", "", "Comma-separated match entries (geosite:name, geoip:name, plain domain, or CIDR) that are blocked entirely")
	dpiSocks := flag.String("dpi-socks", "", "Local SOCKS5 DPI-bypass proxy host:port (e.g. ByeDPI) that -route-dpi traffic is sent through while it can reach -dpi-check; otherwise that traffic goes through the tunnel. Empty = off")
	routeDPI := flag.String("route-dpi", "", "Comma-separated match entries (same syntax as -route-direct) sent through -dpi-socks; empty = built-in YouTube and Discord domain list")
	routingPath := flag.String("routing", "", `Path to a JSON file of ordered routing rules ({"default":"proxy"|"direct","rules":[{"action":"proxy"|"direct"|"block"|"dpi","domain":[...],"ip":[...],"port":"443","network":"udp","protocol":["bittorrent"]}]}), first match wins; replaces -route-direct/-route-block/-route-dpi`)
	dpiCheck := flag.String("dpi-check", "https://www.youtube.com/generate_204", "URL fetched through -dpi-socks to tell whether the DPI-bypass path works; must be a site outside mobile whitelists")
	dpiCheckInterval := flag.Int("dpi-check-interval", 30, "Seconds between -dpi-check probes")
	fakeDNS := flag.Bool("fakedns", false, "Serve synthetic IPs for DNS lookups instead of resolving for real, recovering the domain via sniffing for routing (useful for apps/protocols that resolve via IP before connecting)")
	fragment := flag.String("fragment", "", "Split the TLS ClientHello of direct connections to the server (security=tls/reality): packets,length,delay (e.g. tlshello,100-200,10-20); empty = off")
	noise := flag.String("noise", "", `Send junk UDP packets before the first packet to the server, against DPI of UDP protocols (hysteria2, mKCP, XHTTP over HTTP/3, WireGuard): a JSON array of Xray finalmask noise items, e.g. [{"rand":"10-20","delay":"10-16"}]; empty = off`)
	serverResolveDoH := flag.String("server-resolve-doh", "", "Resolve the -link server's domain through this DNS-over-HTTPS server (https://host/dns-query) instead of the system resolver, falling back to the system resolver if it doesn't answer; SNI and Host are not changed. Empty = off")
	serverResolveIP := flag.String("server-resolve-ip", "", "IP address of the -server-resolve-doh server, so its own name isn't looked up through the system resolver (optional)")
	tcpUserTimeout := flag.Int("tcp-user-timeout", 30, "Seconds without an ACK after which a TCP connection to the server is dropped (TCP_USER_TIMEOUT), so connections left on a dead network fail fast; applies to vless/trojan links, 0 = off")
	xrayJSON := flag.String("xray-json", "", "Path to a ready-made Xray client config (one JSON object, as in Remnawave/Marzban JSON subscriptions) run nearly as is: its outbounds, routing, DNS, observatory and mux are kept, its inbounds, log, api, reverse and metrics are replaced or removed")
	testLinks := flag.String("test-links", "", "Measure the real delay of each proxy link in this file (one per line, - for stdin), print one JSON line per link to stdout and exit")
	testConfigs := flag.String("test-configs", "", "Measure the real delay of the proxy outbound of each Xray config in this JSON array file (- for stdin), print one JSON line per config to stdout and exit")
	testURL := flag.String("test-url", "http://connectivitycheck.gstatic.com/generate_204", "URL requested through each server by -test-links/-test-configs")
	testTimeout := flag.Int("test-timeout", 5, "Timeout of each request of a -test-links/-test-configs check in seconds")
	testRounds := flag.Int("test-rounds", 2, "Timed requests per -test-links/-test-configs check after an untimed warm-up one (1-5); the lowest time is reported")
	testConcurrency := flag.Int("test-concurrency", 8, "Number of -test-links/-test-configs checks run at once")
	configPath := flag.String("config", "config.yaml", "Path to YAML config file (loaded if present; explicit CLI flags override its values)")
	flag.Parse()

	setFlags := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	fileCfg, err := loadFileConfig(*configPath, setFlags["config"])
	if err != nil {
		log.Fatalf("Failed to load config file %s: %v", *configPath, err)
	}
	if fileCfg != nil {
		applyFileConfig(fileCfg, setFlags,
			link, wgConfigPath, wgPrivateKey, wgPublicKey, wgPresharedKey, wgEndpoint, wgAddress,
			listen, httpSep, dnsServers, dnsQueryStrategy, localAddress, directAddress, localSocks5, statsSocket, proxyUser, proxyPass,
			assetsPath, routeDirect, routeBlock, hcDestination, fragment, dpiSocks, routeDPI, dpiCheck,
			wgMTU, wgKeepAlive, hcInterval, muxConcurrency, dpiCheckInterval, tcpUserTimeout, debug, fakeDNS, socks5Chain, xrayJSON,
			noise, serverResolveDoH, serverResolveIP, routingPath)
		log.Printf("Loaded config file %s", *configPath)
	}

	if *testLinks != "" && *testConfigs != "" {
		log.Fatal("-test-links and -test-configs cannot be used together")
	}
	testMode := *testLinks != "" || *testConfigs != ""
	if *listen == "" && !testMode {
		log.Fatal("-listen is required")
	}

	if *assetsPath != "" {
		if err := os.Setenv("XRAY_LOCATION_ASSET", *assetsPath); err != nil {
			log.Fatalf("Failed to set XRAY_LOCATION_ASSET: %v", err)
		}
	}

	queryStrategy, err := normalizeQueryStrategy(*dnsQueryStrategy)
	if err != nil {
		log.Fatal(err)
	}
	fragmentMask, err := parseFragment(*fragment)
	if err != nil {
		log.Fatal(err)
	}
	if fragmentMask != nil && *link == "" && !testMode && *xrayJSON == "" {
		log.Println("warning: -fragment only applies to -link (vless/trojan) and will be ignored")
	}
	noiseMask, err := parseNoise(*noise)
	if err != nil {
		log.Fatal(err)
	}
	wgMode := *wgConfigPath != "" || (*wgPrivateKey != "" && *wgPublicKey != "" && *wgEndpoint != "")
	if noiseMask != nil && *link == "" && !wgMode && !testMode && *xrayJSON == "" {
		log.Println("warning: -noise only applies to -link and -wg and will be ignored")
	}
	resolve, err := parseServerResolve(*serverResolveDoH, *serverResolveIP)
	if err != nil {
		log.Fatal(err)
	}
	if resolve == nil && strings.TrimSpace(*serverResolveIP) != "" {
		log.Println("warning: -server-resolve-ip has no effect without -server-resolve-doh and will be ignored")
	}
	if resolve != nil && *link == "" && !testMode && *xrayJSON == "" {
		log.Println("warning: -server-resolve-doh only applies to -link and will be ignored")
	}

	var dnsList []string
	for s := range strings.SplitSeq(*dnsServers, ",") {
		if s = strings.TrimSpace(s); s != "" {
			dnsList = append(dnsList, s)
		}
	}

	if testMode {
		opts := linkTestOptions{
			dns:           dnsList,
			queryStrategy: queryStrategy,
			fragment:      fragmentMask,
			noise:         noiseMask,
			serverResolve: resolve,
		}
		if *testConfigs != "" {
			// A config brings its own transport and DNS settings: -fragment, -noise and
			// -server-resolve-doh are not added to it.
			opts.fragment, opts.noise, opts.serverResolve = nil, nil, nil
			runTestLinksMode("-test-configs", *testConfigs, *testURL, *testTimeout, *testConcurrency, *testRounds, opts, *debug, runConfigTests)
		} else {
			runTestLinksMode("-test-links", *testLinks, *testURL, *testTimeout, *testConcurrency, *testRounds, opts, *debug, runLinkTests)
		}
		return
	}

	routingCfg, routingNotes, err := loadRoutingFlag(*routingPath, *xrayJSON != "", *routeDirect, *routeBlock, *routeDPI)
	if err != nil {
		log.Fatal(err)
	}
	for _, n := range routingNotes {
		log.Println(n)
	}

	if *xrayJSON != "" {
		// The config brings its own outbounds, so every flag that builds one conflicts with it.
		conflicts := []struct {
			name string
			set  bool
		}{
			{"-link", *link != ""},
			{"-wg", *wgConfigPath != ""},
			{"-wg-private-key", *wgPrivateKey != ""},
			{"-wg-public-key", *wgPublicKey != ""},
			{"-wg-preshared-key", *wgPresharedKey != ""},
			{"-wg-endpoint", *wgEndpoint != ""},
			{"-wg-address", *wgAddress != ""},
			{"-wg-mtu", *wgMTU != 0},
			{"-wg-keepalive", *wgKeepAlive != 0},
			{"-local-socks5", *localSocks5 != ""},
			{"-local-address", *localAddress != ""},
			{"-direct-address", *directAddress != ""},
			{"-socks5-chain", *socks5Chain},
		}
		for _, c := range conflicts {
			if c.set {
				log.Fatalf("-xray-json cannot be used together with %s", c.name)
			}
		}
		// The config's own routing, transport, DNS and balancers take their place.
		for _, name := range xrayJSONIgnored([]namedFlag{
			{"-route-direct", *routeDirect != ""},
			{"-route-block", *routeBlock != ""},
			{"-fragment", fragmentMask != nil},
			{"-noise", noiseMask != nil},
			{"-server-resolve-doh", resolve != nil},
			{"-mux", *muxConcurrency != 0},
			{"-hc-interval", *hcInterval != 30},
			{"-hc-destination", *hcDestination != "http://connectivitycheck.gstatic.com/generate_204"},
		}) {
			log.Printf("warning: %s is ignored with -xray-json (the config brings its own)", name)
		}
		if *tcpUserTimeout < 0 {
			log.Fatalf("Invalid -tcp-user-timeout %d: must not be negative", *tcpUserTimeout)
		}
	}

	// dpiSocksAddr stays empty (and the generated config unchanged) unless -dpi-socks is set.
	var dpiSocksAddr, routeDPIList string
	if *dpiSocks != "" {
		parseHostPort("-dpi-socks", *dpiSocks)
		if u, err := url.Parse(*dpiCheck); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			log.Fatalf("Invalid -dpi-check %q: want an http:// or https:// URL", *dpiCheck)
		}
		if *dpiCheckInterval <= 0 {
			log.Fatalf("Invalid -dpi-check-interval %d: must be positive", *dpiCheckInterval)
		}
		dpiSocksAddr = *dpiSocks
		routeDPIList = *routeDPI
		label := routeDPIList
		if domains, ips := parseRouteSpec(routeDPIList); len(domains) == 0 && len(ips) == 0 {
			routeDPIList, label = defaultRouteDPI, "YouTube, Discord (built-in list)"
		}
		if routingCfg != nil {
			routeDPIList = ""
			if label = routingDPILabel(routingCfg); label == "" {
				// Nothing to send through it: no dpi-out, no checks.
				dpiSocksAddr = ""
				log.Println(`warning: -dpi-socks has no effect: the -routing file has no enabled "dpi" rules`)
			}
		}
		if dpiSocksAddr != "" {
			log.Printf("DPI route: %s for %s (check %s every %ds)", dpiSocksAddr, label, *dpiCheck, *dpiCheckInterval)
		}
	} else if *routeDPI != "" {
		log.Println("warning: -route-dpi has no effect without -dpi-socks and will be ignored")
	} else if routingCfg != nil && len(routingCfg.dpiRules()) > 0 {
		log.Println(`warning: the -routing file's "dpi" rules have no effect without -dpi-socks and are skipped`)
	}
	route := routeSpec{direct: *routeDirect, block: *routeBlock, dpiSocks: dpiSocksAddr, dpi: routeDPIList, file: routingCfg}

	var parsedLocalSocks5, localSocks5User, localSocks5Pass string
	if *localSocks5 != "" {
		parsedLocalSocks5 = *localSocks5
		if parts := strings.SplitN(parsedLocalSocks5, "@", 2); len(parts) == 2 {
			parsedLocalSocks5 = parts[1]
			creds := strings.SplitN(parts[0], ":", 2)
			localSocks5User = creds[0]
			if len(creds) == 2 {
				localSocks5Pass = creds[1]
			}
		}
	}

	var jsonConfig []byte
	// resolveCfgs are the -link configs, for the -server-resolve-doh warm-up.
	var resolveCfgs []*ProxyConfig
	// dualOutbound is true whenever the generated config ends up with a "local"/"direct"
	// balancer topology (any dual-route mode below), so the observatory-status goroutine and
	// the stats socket's outbound list can be driven by the same decision instead of each
	// re-deriving it from flags on their own.
	var dualOutbound bool

	// proxyTags are the outbounds whose traffic the stats socket counts.
	proxyTags := []string{"proxy"}

	// Determine mode based on flags (flags > file > link)
	useWgFlags := *wgPrivateKey != "" && *wgPublicKey != "" && *wgEndpoint != ""

	if *xrayJSON != "" {
		// Mode 0: a ready-made Xray config (conflicting flags were rejected above)
		raw, err := os.ReadFile(*xrayJSON)
		if err != nil {
			log.Fatalf("Failed to read -xray-json file: %v", err)
		}
		res, err := prepareXrayJSONConfig(raw, xrayJSONOptions{
			listen:         *listen,
			http:           *httpSep,
			user:           *proxyUser,
			pass:           *proxyPass,
			fakeDNS:        *fakeDNS,
			debug:          *debug,
			dns:            dnsList,
			queryStrategy:  queryStrategy,
			dpiSocks:       dpiSocksAddr,
			routeDPI:       routeDPIList,
			tcpUserTimeout: *tcpUserTimeout,
		})
		if err != nil {
			log.Fatalf("xray-json: %v", err)
		}
		for _, w := range res.warnings {
			log.Printf("xray-json: warning: %s", w)
		}
		dnsExplicit := setFlags["dns"] || (fileCfg != nil && fileCfg.DNS != "")
		if res.dnsFromConfig && dnsExplicit {
			log.Println("xray-json: the config has its own \"dns\" section, -dns is ignored")
		}
		if res.queryStrategyFromConfig && queryStrategy != "" {
			log.Println("xray-json: the config sets its own dns.queryStrategy, -dns-query-strategy is ignored")
		}
		// Only a summary: the config itself carries keys and passwords.
		balancers := "no"
		if res.balancers > 0 {
			balancers = fmt.Sprintf("yes (%d)", res.balancers)
		}
		log.Printf("Using Xray config from %s: %d outbounds, default %q, balancers: %s", *xrayJSON, res.outbounds, res.defaultTag, balancers)
		jsonConfig = res.config
		proxyTags = res.proxyTags
	} else if useWgFlags {
		// Mode 1: WireGuard from flags (highest priority)
		log.Println("Using WireGuard config from flags")

		var addrs []string
		if *wgAddress != "" {
			for addr := range strings.SplitSeq(*wgAddress, ",") {
				addrs = append(addrs, strings.TrimSpace(addr))
			}
		}

		iface := &WireGuardInterfaceConfig{
			PrivateKey: *wgPrivateKey,
			Address:    addrs,
			MTU:        *wgMTU,
		}
		peer := &WireGuardPeerConfig{
			PublicKey:    *wgPublicKey,
			PresharedKey: *wgPresharedKey,
			Endpoint:     *wgEndpoint,
			KeepAlive:    *wgKeepAlive,
		}
		jsonConfig, err = buildWireGuardXrayConfig(iface, peer, *listen, *httpSep, dnsList, queryStrategy, *debug, *proxyUser, *proxyPass, route, *fakeDNS, noiseMask)
		if err != nil {
			log.Fatal("Failed to build WireGuard Xray configuration from flags:", err)
		}
	} else if *wgConfigPath != "" {
		// Mode 2: WireGuard from config file
		log.Printf("Using WireGuard config from %s", *wgConfigPath)
		iface, peer, err := parseWireGuardConfig(*wgConfigPath)
		if err != nil {
			log.Fatalf("Failed to parse WireGuard config %s: %v", *wgConfigPath, err)
		}
		jsonConfig, err = buildWireGuardXrayConfig(iface, peer, *listen, *httpSep, dnsList, queryStrategy, *debug, *proxyUser, *proxyPass, route, *fakeDNS, noiseMask)
		if err != nil {
			log.Fatal("Failed to build WireGuard Xray configuration from file:", err)
		}
	} else if *link != "" {
		// Mode 3: vless/trojan/hysteria2 from link
		cfg, err := parseProxyLink(*link)
		if err != nil {
			log.Fatal("Failed to parse proxy link:", err)
		}
		if cfg.Protocol == "hysteria2" && *muxConcurrency > 0 {
			log.Println("warning: -mux is not applicable to hysteria2 and will be ignored")
		}
		if cfg.Params["allowInsecure"] != "" || cfg.Params["insecure"] != "" {
			log.Println(`warning: "allowInsecure"/"insecure" is no longer supported by this xray-core build and is ignored; use "pinnedPeerCertSha256" instead`)
		}
		// Lock in the TLS SNI from the link's own address before -local-address/-direct-address
		// can override cfg.Address for routing. Otherwise, a link with no explicit sni= param
		// would end up sending the tunnel/CDN address as SNI instead of the real server's,
		// breaking the TLS handshake against the real server's certificate.
		if cfg.Params["sni"] == "" {
			cfg.Params["sni"] = cfg.Address
		}
		var cfgs []*ProxyConfig
		var chainDualRoute bool

		if *socks5Chain {
			if cfg.Protocol == "hysteria2" {
				log.Fatal("-socks5-chain is not supported for hysteria2 (its QUIC dialer can't chain through a SOCKS5 hop)")
			}
			if parsedLocalSocks5 == "" {
				log.Fatal("-socks5-chain requires -local-socks5 to be set")
			}
			if _, _, err := net.SplitHostPort(parsedLocalSocks5); err != nil {
				log.Fatalf("Invalid -local-socks5 %q: %v", *localSocks5, err)
			}
			if *directAddress != "" {
				// Dual route: always reach the same server, preferring a direct connection
				// and falling back to the same address dialed through -local-socks5 (chained)
				// if the direct path is unreachable.
				chainDualRoute = true
				dualOutbound = true
				if *localAddress != "" {
					log.Fatal("-local-address cannot be used together with -socks5-chain and -direct-address")
				}
				host, port := parseHostPort("-direct-address", *directAddress)
				cfg.Address = host
				cfg.Port = port
				cfgs = []*ProxyConfig{cfg}
				log.Printf("Using load balancer: direct route to %s:%d, SOCKS5-chained (%s) route to the same address", host, port, parsedLocalSocks5)
			} else {
				if *localAddress != "" {
					host, port := parseHostPort("-local-address", *localAddress)
					cfg.Address = host
					cfg.Port = port
				}
				cfgs = []*ProxyConfig{cfg}
				log.Printf("Using %s chained through local SOCKS5 %s", cfg.Protocol, parsedLocalSocks5)
			}
		} else if parsedLocalSocks5 != "" {
			if *directAddress == "" {
				log.Fatal("When used with -link, -local-socks5 requires -direct-address to be specified for load balancing")
			}
			if *localAddress != "" {
				log.Fatal("-local-socks5 and -local-address cannot be used together")
			}
			if _, _, err := net.SplitHostPort(parsedLocalSocks5); err != nil {
				log.Fatalf("Invalid -local-socks5 %q: %v", *localSocks5, err)
			}
			host, port := parseHostPort("-direct-address", *directAddress)
			cfg.Address = host
			cfg.Port = port
			cfgs = []*ProxyConfig{cfg}
			dualOutbound = true
			log.Printf("Using load balancer: SOCKS5 local route %s, %s direct route %s:%d", parsedLocalSocks5, cfg.Protocol, host, port)
		} else {
			if *localAddress != "" {
				host, port := parseHostPort("-local-address", *localAddress)
				cfg.Address = host
				cfg.Port = port
			}

			cfgs = []*ProxyConfig{cfg}

			if *directAddress != "" {
				host, port := parseHostPort("-direct-address", *directAddress)
				cfg2, err := parseProxyLink(*link)
				if err != nil {
					log.Fatal("Failed to parse proxy link for direct config:", err)
				}
				if cfg2.Params["sni"] == "" {
					cfg2.Params["sni"] = cfg2.Address
				}
				cfg2.Address = host
				cfg2.Port = port
				cfgs = append(cfgs, cfg2)
				dualOutbound = true
				log.Printf("Using %s with load balancer: local route %s:%d, direct route %s:%d", cfg.Protocol, cfg.Address, cfg.Port, host, port)
			} else {
				log.Printf("Using %s config from link", cfg.Protocol)
			}
		}

		if *tcpUserTimeout < 0 {
			log.Fatalf("Invalid -tcp-user-timeout %d: must not be negative", *tcpUserTimeout)
		}
		// Same rule as -fragment below, minus the socks5-chain exclusion: the dialerProxy
		// outbound still carries the setting alongside dialerProxy.
		for _, c := range cfgs {
			if !isLocalHost(c.Address) {
				c.TCPUserTimeout = *tcpUserTimeout
			}
		}

		for _, w := range applyDirectDialOptions(cfgs, *socks5Chain && !chainDualRoute, directDialOptions{
			fragment:      fragmentMask,
			noise:         noiseMask,
			resolve:       resolve,
			queryStrategy: queryStrategy,
		}) {
			log.Println(w)
		}

		resolveCfgs = cfgs
		jsonConfig, err = buildXrayConfig(cfgs, parsedLocalSocks5, localSocks5User, localSocks5Pass, *listen, *httpSep, dnsList, queryStrategy, *debug, *hcInterval, *muxConcurrency, *proxyUser, *proxyPass, route, *hcDestination, *fakeDNS, *socks5Chain, chainDualRoute, resolve)
		if err != nil {
			log.Fatal("Failed to build Xray configuration:", err)
		}
	} else if parsedLocalSocks5 != "" {
		// Mode 4: Standalone SOCKS5 proxy
		log.Printf("Using standalone SOCKS5 upstream from %s", parsedLocalSocks5)
		_, _, err := net.SplitHostPort(parsedLocalSocks5)
		if err != nil {
			log.Fatalf("Invalid -local-socks5 %q: %v", *localSocks5, err)
		}
		jsonConfig, err = buildSocks5XrayConfig(parsedLocalSocks5, localSocks5User, localSocks5Pass, *listen, *httpSep, dnsList, queryStrategy, *debug, *proxyUser, *proxyPass, route, *fakeDNS)
		if err != nil {
			log.Fatal("Failed to build SOCKS5 Xray configuration:", err)
		}
	} else {
		log.Fatal("No configuration provided. Use -link (vless/trojan/hysteria2), -wg (for WireGuard file), wg-* flags, -local-socks5 or -xray-json.")
	}

	// Drop geo entries naming categories the installed geo files lack, so one such rule doesn't
	// keep the whole config from loading. Nothing changes when every category is there.
	jsonConfig, geoReport, err := applyGeoFilter(jsonConfig, geoFileCodes)
	if err != nil {
		log.Fatal(err)
	}
	for _, w := range geoReport.warnings() {
		log.Println(w)
	}
	// The one machine-readable line for the app.
	if line := geoReport.appLine(); line != "" {
		log.Println(line)
	}

	// Load config using serial.LoadJSONConfig (requires io.Reader)
	config, err := serial.LoadJSONConfig(strings.NewReader(string(jsonConfig)))
	if err != nil {
		log.Fatal("Failed to load configuration:", err)
	}

	server, err := core.New(config)
	if err != nil {
		log.Fatal("Failed to create Xray instance:", err)
	}
	// -server-resolve-doh: from here on the first connections to the server wait for the warm-up
	// (at most serverResolveWarmupMs) instead of falling back to the system resolver early.
	var warmup *serverResolveDNS
	if resolve != nil {
		warmup = newServerWarmup(server, resolveCfgs)
	}

	if err := server.Start(); err != nil {
		log.Fatal("Failed to start Xray:", err)
	}
	warmup.start(log.Printf)

	if *httpSep != "" {
		log.Printf("Xray started -> SOCKS5 on %s, HTTP on %s", *listen, *httpSep)
	} else {
		log.Printf("Xray started -> proxy on %s", *listen)
	}

	if dualOutbound {
		go func() {
			prev := ""
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				feat := server.GetFeature(extension.ObservatoryType())
				obs, ok := feat.(extension.Observatory)
				if !ok {
					continue
				}
				result, err := obs.GetObservation(context.Background())
				if err != nil {
					continue
				}
				or, ok := result.(*observatory.ObservationResult)
				if !ok {
					continue
				}
				statuses := or.GetStatus()
				if len(statuses) == 0 {
					if prev != "pending" {
						log.Println("active route: pending (waiting for first check)")
						prev = "pending"
					}
					continue
				}

				// Mirror balancer logic: direct if alive, else fallback to local.
				alive := make(map[string]int64) // tag → delay
				for _, s := range statuses {
					if s.GetAlive() {
						alive[s.GetOutboundTag()] = s.GetDelay()
					}
				}
				active := "local" // fallback
				if d, ok := alive["direct"]; ok {
					_ = d
					active = "direct"
				}

				if active != prev {
					switch active {
					case "direct":
						log.Printf("active route: direct (delay %dms)", alive["direct"])
					case "local":
						if d, ok := alive["local"]; ok {
							log.Printf("active route: local (delay %dms, direct unreachable)", d)
						} else {
							log.Println("active route: local (fallback, both unreachable)")
						}
					}
					prev = active
				}
			}
		}()
	}

	if dpiSocksAddr != "" {
		on, off, err := dpiRouterConfigs(config)
		if err != nil {
			log.Fatal("DPI route: ", err)
		}
		r, ok := server.GetFeature(routing.RouterType()).(routing.Router)
		if !ok {
			log.Fatal("DPI route: Xray router is not available")
		}
		go watchDPIRoute(r, dpiSocksAddr, *dpiCheck, time.Duration(*dpiCheckInterval)*time.Second, on, off)
	}

	// dpi-out is left out on purpose: it never carries tunnel traffic.
	outboundTags := proxyTags
	if dualOutbound {
		outboundTags = []string{"local", "direct"}
	}
	startStatsSocket(*statsSocket, server, outboundTags, dualOutbound)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	server.Close()
	log.Println("Xray stopped")
}
