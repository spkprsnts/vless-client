package xrayconf

import (
	"net"
	"slices"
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

// ParseRouteSpec splits a comma-separated routing match spec (e.g. "geosite:cn,geoip:cn,geoip:private")
// into the "domain" and "ip" arrays used by an Xray field routing rule. "geoip:" entries and literal
// IPs/CIDRs go to ip[]; everything else (geosite:, domain:, full:, regexp:, keyword:, or a bare domain)
// goes to domain[]. Requires geoip.dat/geosite.dat to be reachable via -assets-path (XRAY_LOCATION_ASSET).
// The two arrays must not share one Xray rule: conditions inside a rule are ANDed, so a mixed
// list would only match a domain whose IP is also in the ip list (see buildDPIRouting).
func ParseRouteSpec(spec string) (domains []string, ips []string) {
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

// Tags for the -dpi-socks route. Like "bypass-out" (see geoRoutingTags), the outbound tag must not start with
// "direct", "local" or "proxy" (balancer selectors match by prefix). The rules carry a ruleTag
// so WatchDPIRoute can drop them from the live router while the DPI path is unreachable.
const (
	dpiOutboundTag = "dpi-out"
	dpiRuleTag     = "dpi-route"
	dpiQUICRuleTag = "dpi-route-quic"
	// Xray rejects a repeated non-empty ruleTag, so the ip half of a rule split by
	// buildDPIRouting gets its own tag.
	dpiIPRuleTag     = "dpi-route-ip"
	dpiQUICIPRuleTag = "dpi-route-quic-ip"
)

// isDPIRuleTag reports whether tag belongs to a DPI rule (see dpiRouteTagPrefix).
func isDPIRuleTag(tag string) bool {
	return tag == dpiRuleTag || strings.HasPrefix(tag, dpiRouteTagPrefix)
}

// DefaultRouteDPI is what -dpi-socks routes when -route-dpi is empty: YouTube and Discord, as plain domains
// so it works without geosite.dat.
const DefaultRouteDPI = "domain:youtube.com,domain:youtu.be,domain:googlevideo.com,domain:ytimg.com,domain:ggpht.com,domain:youtube-nocookie.com,domain:youtubei.googleapis.com," +
	"domain:discord.com,domain:discord.gg,domain:discord.media,domain:discordapp.com,domain:discordapp.net,domain:discordcdn.com,domain:discord.co,domain:discord.dev,domain:discord.gift,domain:discord.new,domain:discordstatus.com,domain:dis.gd"

// geoRoutingTags names the outbounds the routing rules go to: block for "block" rules and the QUIC
// copies of DPI rules, dpi for DPI rules, bypass for "direct" rules.
//
// The freedom outbound is deliberately NOT tagged "direct-out": Xray's balancer selector
// matching is prefix-based (strings.HasPrefix, see app/proxyman/outbound.Manager.Select), so a
// dual-route balancer selecting on "direct" (the dual route's "direct" outbound) would also match
// "direct-out" and fold this unencrypted, untunneled freedom outbound into its candidate pool.
// Since a raw connection almost always pings faster than one through the tunnel, leastping would
// then route ALL general traffic (not just the "direct" rules) through it — silently bypassing the
// tunnel entirely. "bypass-out" shares no prefix with "direct"/"local".
type geoRoutingTags struct {
	block, dpi, bypass string
}

// defaultGeoTags are the outbound tags of the link/WireGuard/SOCKS5 modes.
var defaultGeoTags = geoRoutingTags{block: "block-out", dpi: dpiOutboundTag, bypass: "bypass-out"}

// buildDPIRouting builds the -route-dpi rules and outbounds added to a -xray-json config: the
// blackhole (tags.block) and SOCKS5 (tags.dpi, to dpiSocks) outbounds, and first rules that send
// UDP 443 of the entries to tags.block, so QUIC can't slip past the DPI bypass and clients fall back
// to TCP, then the rules that send the rest to tags.dpi. Nothing if routeDPI has no entries.
//
// Entries of the list are alternatives (OR), but Xray ANDs the conditions inside a single rule: one
// rule with both "domain" and "ip" would only match a sniffed domain whose IP is also in the ip list,
// and never a bare-IP connection. So the list becomes up to two rules of each kind, one with only
// "domain" and one with only "ip" (an empty half is omitted); the ip halves carry their own ruleTags.
func buildDPIRouting(tags geoRoutingTags, dpiSocks, routeDPI string) (outbounds []any, rules []any) {
	domains, ips := ParseRouteSpec(routeDPI)
	var quics, plains []any
	for _, half := range []struct {
		key          string
		values       []string
		tag, quicTag string
	}{{"domain", domains, dpiRuleTag, dpiQUICRuleTag}, {"ip", ips, dpiIPRuleTag, dpiQUICIPRuleTag}} {
		if len(half.values) == 0 {
			continue
		}
		quics = append(quics, map[string]any{"type": "field", half.key: slices.Clone(half.values),
			"network": "udp", "port": 443, "outboundTag": tags.block, "ruleTag": half.quicTag})
		plains = append(plains, map[string]any{"type": "field", half.key: half.values,
			"outboundTag": tags.dpi, "ruleTag": half.tag})
	}
	if len(plains) == 0 {
		return nil, nil
	}
	outbounds = []any{
		map[string]any{"tag": tags.block, "protocol": "blackhole", "settings": map[string]any{}},
		buildSocks5Outbound(tags.dpi, dpiSocks, "", ""),
	}
	return outbounds, append(quics, plains...)
}
