package xrayconf

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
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

// ParseFragment turns -fragment's "packets,length,delay" into Xray's finalmask "fragment"
// TCP mask (length and delay are ranges like "100-200", delay in ms).
func ParseFragment(v string) (map[string]any, error) {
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

// DirectDialOptions are the flags that only apply to connections dialed straight to the server.
type DirectDialOptions struct {
	Fragment, Noise map[string]any
	Resolve         *ServerResolve
	QueryStrategy   string
}

// ApplyDirectDialOptions sets o on the -link cfgs whose connection goes straight onto the network:
// not to the kernel's own local address (-local-address), and not when the only route is a hop
// chained through -local-socks5 (chainedOnly; that SOCKS5 proxy also resolves the server address
// itself). -server-resolve-doh further needs a domain to resolve. It returns the lines to log:
// warnings, and a note on what -server-resolve-doh does.
func ApplyDirectDialOptions(cfgs []*ProxyConfig, chainedOnly bool, o DirectDialOptions) []string {
	var warnings []string
	if o.Fragment != nil && !chainedOnly {
		for _, c := range cfgs {
			if !IsLocalHost(c.Address) {
				c.Fragment = o.Fragment
			}
		}
	}
	if o.Noise != nil && len(cfgs) > 0 {
		switch {
		case chainedOnly:
			warnings = append(warnings, "warning: -noise does not apply to connections chained through -local-socks5 and will be ignored")
		case !linkUsesUDP(cfgs[0]):
			warnings = append(warnings, fmt.Sprintf("warning: -noise only applies to UDP transports (hysteria2, mKCP, XHTTP over HTTP/3) and is ignored for this %s link", cfgs[0].Protocol))
		default:
			for _, c := range cfgs {
				if !IsLocalHost(c.Address) {
					c.Noise = o.Noise
				}
			}
		}
	}
	if o.Resolve != nil {
		if chainedOnly {
			return append(warnings, "warning: -server-resolve-doh does not apply to connections chained through -local-socks5 (the SOCKS5 proxy resolves the server address) and will be ignored")
		}
		strategy := ServerResolveStrategy(o.QueryStrategy)
		for _, c := range cfgs {
			if serverAddressResolvable(c.Address) {
				c.ResolveStrategy = strategy
			}
		}
		if len(ResolveDomains(cfgs)) > 0 {
			warnings = append(warnings, fmt.Sprintf("Server address: resolved through DoH %s (system resolver if it doesn't answer)", o.Resolve.describe()))
		} else {
			warnings = append(warnings, "Server address needs no lookup (an IP or the local -local-address): -server-resolve-doh is ignored")
		}
	}
	return warnings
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

// IsLocalHost reports whether host is a loopback/unspecified address, i.e. a local kernel's
// listener (-local-address) rather than the real server.
func IsLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// ParseProxyLink parses a vless://, trojan://, or hysteria2:// (hy2://) link. All four
// schemes share the same shape: scheme://credential@host:port[/][?params][#name].
func ParseProxyLink(link string) (*ProxyConfig, error) {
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

// BuildOutbound builds a single outbound map (vless or trojan) for use in Xray config.
// Hysteria2 is handled separately by buildHysteriaOutbound since it uses a dedicated
// QUIC-based transport instead of the ws/grpc/xhttp transports vless/trojan share.
func BuildOutbound(cfg *ProxyConfig, tag string, muxConcurrency int) map[string]any {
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
