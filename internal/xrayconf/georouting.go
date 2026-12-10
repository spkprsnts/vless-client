package xrayconf

import (
	"maps"
	"net"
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
// list would only match a domain whose IP is also in the ip list (see buildGeoRouting).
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

// Tags for the -dpi-socks route. Like "bypass-out" below, the outbound tag must not start with
// "direct", "local" or "proxy" (balancer selectors match by prefix). The rules carry a ruleTag
// so WatchDPIRoute can drop them from the live router while the DPI path is unreachable.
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

// DefaultRouteDPI is what -dpi-socks routes when -route-dpi is empty: YouTube and Discord, as plain domains
// so it works without geosite.dat.
const DefaultRouteDPI = "domain:youtube.com,domain:youtu.be,domain:googlevideo.com,domain:ytimg.com,domain:ggpht.com,domain:youtube-nocookie.com,domain:youtubei.googleapis.com," +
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
// dual-route balancer selecting on "direct" (the dual route's "direct" outbound) would also match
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
		domains, ips := ParseRouteSpec(spec)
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
