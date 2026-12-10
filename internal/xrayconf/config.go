package xrayconf

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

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

// Simple INI parser for WireGuard config
func ParseWireGuardConfig(path string) (*WireGuardInterfaceConfig, *WireGuardPeerConfig, error) {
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

// BuildDNS builds Xray's "dns" section. queryStrategy also applies to what dns-out answers:
// with UseIPv4, AAAA queries get an empty NOERROR reply.
func BuildDNS(servers []string, queryStrategy string) map[string]any {
	dns := map[string]any{"servers": servers}
	if queryStrategy != "" {
		dns["queryStrategy"] = queryStrategy
	}
	return dns
}

// dns builds the "dns" section for b: BuildDNS, plus dns.tag when b needs one (see routingDNSTag).
func (b builtRouting) dns(servers []string, queryStrategy string) map[string]any {
	dns := BuildDNS(servers, queryStrategy)
	if b.dnsTag != "" {
		dns["tag"] = b.dnsTag
	}
	return dns
}

// NormalizeQueryStrategy validates a -dns-query-strategy value and returns its canonical
// spelling. Xray itself silently falls back to UseIP on anything it doesn't recognize, which
// for a typo'd UseIPv4 would quietly hand out AAAA records again.
func NormalizeQueryStrategy(v string) (string, error) {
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
func BuildWireGuardXrayConfig(iface *WireGuardInterfaceConfig, peer *WireGuardPeerConfig, listenAddr, httpAddr string, dns []string, dnsQueryStrategy string, debug bool, authUser, authPass string, route RouteSpec, fakeDNS bool, noise map[string]any) ([]byte, error) {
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

// Generate Xray configuration. When len(cfgs) > 1, enables load balancing with health checks.
// resolve, if set, is -server-resolve-doh for the cfgs that have a ResolveStrategy.
func BuildXrayConfig(cfgs []*ProxyConfig, localSocks5, localSocks5User, localSocks5Pass, listenAddr, httpAddr string, dns []string, dnsQueryStrategy string, debug bool, hcInterval, muxConcurrency int, authUser, authPass string, route RouteSpec, hcDestination string, fakeDNS, socks5Chain, chainDualRoute bool, resolve *ServerResolve) ([]byte, error) {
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
		localOutbound := BuildOutbound(&localCfg, "local", muxConcurrency)
		setDialerProxy(localOutbound, "socks5-chain-out")
		outbounds = append(outbounds,
			localOutbound,
			BuildOutbound(cfgs[0], "direct", muxConcurrency),
			buildSocks5Outbound("socks5-chain-out", localSocks5, localSocks5User, localSocks5Pass),
		)
	} else if socks5Chain {
		// VLESS/Trojan-over-SOCKS5: the proxy protocol itself dials through localSocks5
		// (via streamSettings.sockopt.dialerProxy) instead of treating it as an alternate
		// route, so a local upstream (Tor, another VPN's local proxy, etc.) becomes the
		// transport hop the real proxy server is reached through.
		proxyOutbound := BuildOutbound(cfgs[0], "proxy", muxConcurrency)
		setDialerProxy(proxyOutbound, "socks5-chain-out")
		outbounds = []any{proxyOutbound, buildSocks5Outbound("socks5-chain-out", localSocks5, localSocks5User, localSocks5Pass)}
	} else if localSocks5 != "" {
		tags = []string{"local", "direct"}
		outbounds = append(outbounds, buildSocks5Outbound("local", localSocks5, localSocks5User, localSocks5Pass))
		// cfgs[0] is the direct proxy config
		outbounds = append(outbounds, BuildOutbound(cfgs[0], "direct", muxConcurrency))
	} else if len(cfgs) == 1 {
		outbounds = []any{BuildOutbound(cfgs[0], "proxy", muxConcurrency)}
	} else {
		tags = []string{"local", "direct"}
		for i, cfg := range cfgs {
			outbounds = append(outbounds, BuildOutbound(cfg, tags[i], muxConcurrency))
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
	// -link mode warms the lookup up (NewServerWarmup), which needs the longer timeout.
	ApplyServerResolve(configJSON, resolve, ResolveDomains(cfgs), serverResolveWarmupMs)

	return json.MarshalIndent(configJSON, "", "  ")
}

// Generate Xray configuration for a standalone SOCKS5 upstream proxy
func BuildSocks5XrayConfig(localSocks5, localSocks5User, localSocks5Pass, listenAddr, httpAddr string, dns []string, dnsQueryStrategy string, debug bool, authUser, authPass string, route RouteSpec, fakeDNS bool) ([]byte, error) {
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
