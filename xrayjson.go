package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/platform/filesystem"
	xjson "github.com/xtls/xray-core/infra/conf/json"
)

// -xray-json runs a ready-made Xray client config, the kind of object Remnawave/Marzban JSON
// subscriptions hand to Happ and v2rayNG. Its outbounds, routing, observatories, DNS and
// transport settings are kept; the inbounds and the service sections are ours. The config comes
// from a subscription and is untrusted: anything that opens ports, writes or reads local files,
// or changes the process environment is removed or rejected.
//
// Xray decodes its JSON with encoding/json, which matches object keys case-insensitively
// ("Inbounds" fills "inbounds"), so every key this file reads or removes is first brought to its
// canonical spelling by canonKeys.

// Tags of what -xray-json adds to a config. The outbound tags carry a prefix so they can't clash
// with the config's own outbounds or fall under its balancer selectors, which match by prefix.
const (
	xjSocksInTag  = "socks-in"
	xjHTTPInTag   = "http-in"
	xjDNSOutTag   = "wt-dns-out"
	xjBlockOutTag = "wt-block-out"
	xjDPIOutTag   = "wt-dpi-out"
)

var xrayJSONGeoTags = geoRoutingTags{block: xjBlockOutTag, dpi: xjDPIOutTag, bypass: "wt-bypass-out"}

// xrayJSONSections are the top-level sections kept from the config, spelled as Xray spells them.
var xrayJSONSections = []string{"log", "routing", "dns", "inbounds", "outbounds", "policy", "stats", "fakeDns", "observatory", "burstObservatory", "version"}

// xrayJSONStripped are the top-level sections removed from the config: api, metrics and reverse
// open ports or a control API (or let the server reach into the device), env sets process
// environment variables (XRAY_LOCATION_ASSET among them), geodata downloads files into the assets
// directory, and the old global transport is only an error in current Xray.
var xrayJSONStripped = []string{"api", "metrics", "reverse", "env", "geodata", "transport"}

// xrayJSONForbiddenKeys are keys whose value is a local file path (TLS certificate and key files,
// TLS/REALITY key logs, Lua scripts, which Xray only loads from files). A config from a
// subscription has no business pointing at files on the device.
var xrayJSONForbiddenKeys = []string{"certificateFile", "keyFile", "masterKeyLog", "script"}

// xrayJSONProxyProtocols are the outbound protocols that carry traffic to a server: the stats
// socket counts their traffic, and -test-configs measures one of them.
var xrayJSONProxyProtocols = []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria", "wireguard", "socks", "http"}

// xrayJSONLocalInbounds are the inbound protocols whose tags in the config's rules now mean our
// SOCKS5/HTTP inbounds.
var xrayJSONLocalInbounds = []string{"socks", "http", "mixed", "tun"}

// xrayJSONOptions are the flags that shape a -xray-json config.
type xrayJSONOptions struct {
	listen, http, user, pass string
	fakeDNS                  bool
	debug                    bool
	dns                      []string // used only if the config has no "dns" section
	queryStrategy            string   // used only if the config's dns has no queryStrategy
	dpiSocks, routeDPI       string   // -dpi-socks (empty = off) and the resolved -route-dpi
	tcpUserTimeout           int      // seconds, 0 = off
}

// xrayJSONResult is a prepared -xray-json config and what main needs to know about it.
type xrayJSONResult struct {
	config     []byte
	proxyTags  []string // outbounds whose traffic the stats socket counts
	defaultTag string   // tag of the first outbound, which Xray uses by default
	outbounds  int      // number of the config's own outbounds
	balancers  int
	assetFiles []string // geo files the rules and DNS refer to
	warnings   []string // what was removed, by name only

	dnsFromConfig           bool // the config has a "dns" section, so -dns was not used
	queryStrategyFromConfig bool // its dns sets queryStrategy, so -dns-query-strategy was not used
}

// prepareXrayJSONConfig turns raw, one Xray client config as JSON, into the config to run: its
// inbounds replaced by ours, service sections removed or replaced, and the DNS hijack (plus the
// -dpi-socks route) added in front of its rules. It has no side effects.
func prepareXrayJSONConfig(raw []byte, opts xrayJSONOptions) (*xrayJSONResult, error) {
	cfg, err := parseXrayJSONObject(raw)
	if err != nil {
		return nil, err
	}
	res := &xrayJSONResult{}

	// Top level: keep the known sections, drop the dangerous ones and anything unknown (e.g.
	// Remnawave's "remarks").
	if err := canonKeys(cfg, append(slices.Clone(xrayJSONSections), xrayJSONStripped...)...); err != nil {
		return nil, err
	}
	// Tags of inbounds that no longer exist, mapped to what replaces them in the rules (nil:
	// nothing, the tag is dropped).
	inboundMap := map[string][]string{}
	localTags := []string{xjSocksInTag}
	if opts.http != "" {
		localTags = append(localTags, xjHTTPInTag)
	}
	if rev, ok := cfg["reverse"].(map[string]any); ok {
		// Reverse bridges act as inbounds: rules match their traffic by inboundTag.
		if err := canonKeys(rev, "bridges"); err != nil {
			return nil, fmt.Errorf("reverse: %v", err)
		}
		for _, b := range asList(rev["bridges"]) {
			if bm, ok := b.(map[string]any); ok {
				if err := canonKeys(bm, "tag"); err != nil {
					return nil, fmt.Errorf("reverse: %v", err)
				}
				if tag := asString(bm["tag"]); tag != "" {
					inboundMap[tag] = nil
				}
			}
		}
	}
	for _, name := range xrayJSONStripped {
		if _, ok := cfg[name]; ok {
			delete(cfg, name)
			res.warnings = append(res.warnings, fmt.Sprintf("removed the %q section", name))
		}
	}
	for k := range cfg {
		if !slices.Contains(xrayJSONSections, k) {
			delete(cfg, k)
		}
	}

	// 1, 2. Inbounds: ours replace them, and their tags in the rules are remapped.
	if v, ok := cfg["inbounds"]; ok && v != nil {
		list, ok := v.([]any)
		if !ok {
			return nil, errors.New(`"inbounds" is not a list`)
		}
		for i, in := range list {
			im, ok := in.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("inbounds[%d] is not an object", i)
			}
			if err := canonKeys(im, "tag", "protocol"); err != nil {
				return nil, fmt.Errorf("inbounds[%d]: %v", i, err)
			}
			tag := asString(im["tag"])
			if tag == "" {
				continue
			}
			if slices.Contains(xrayJSONLocalInbounds, strings.ToLower(asString(im["protocol"]))) {
				inboundMap[tag] = localTags
			} else if _, seen := inboundMap[tag]; !seen {
				inboundMap[tag] = nil
			}
		}
	}

	// Outbounds: kept in their order (the first one is Xray's default), ours go after them.
	outbounds, _ := cfg["outbounds"].([]any)
	if len(outbounds) == 0 {
		return nil, errors.New("the config has no outbounds")
	}
	res.outbounds = len(outbounds)
	configOutTags := map[string]bool{}
	var loopbacks []map[string]any
	for i, o := range outbounds {
		ob, ok := o.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("outbounds[%d] is not an object", i)
		}
		if err := canonKeys(ob, "tag", "protocol", "settings", "streamSettings"); err != nil {
			return nil, fmt.Errorf("outbounds[%d]: %v", i, err)
		}
		tag := asString(ob["tag"])
		protocol := strings.ToLower(asString(ob["protocol"]))
		if i == 0 {
			res.defaultTag = tag
		}
		if tag != "" {
			configOutTags[tag] = true
			if slices.Contains(xrayJSONProxyProtocols, protocol) {
				res.proxyTags = append(res.proxyTags, tag)
			}
		}
		settings, _ := ob["settings"].(map[string]any)
		switch protocol {
		case "vless":
			// A VLESS reverse lets the server open connections into the device, which are
			// then routed like local traffic (to "direct", for example).
			if settings != nil {
				if err := canonKeys(settings, "reverse"); err != nil {
					return nil, fmt.Errorf("outbounds[%d]: %v", i, err)
				}
				if rev, ok := settings["reverse"]; ok {
					if rm, ok := rev.(map[string]any); ok {
						if err := canonKeys(rm, "tag"); err != nil {
							return nil, fmt.Errorf("outbounds[%d]: %v", i, err)
						}
						if rtag := asString(rm["tag"]); rtag != "" {
							if _, seen := inboundMap[rtag]; !seen {
								inboundMap[rtag] = nil
							}
						}
					}
					delete(settings, "reverse")
					res.warnings = append(res.warnings, fmt.Sprintf("removed \"reverse\" from outbound %q", tag))
				}
			}
		case "loopback":
			if settings != nil {
				if err := canonKeys(settings, "inboundTag"); err != nil {
					return nil, fmt.Errorf("outbounds[%d]: %v", i, err)
				}
				loopbacks = append(loopbacks, settings)
			}
		}
		// 10. -tcp-user-timeout, for protocols whose server connection is TCP dialed from here.
		if err := applyXrayJSONSockopt(ob, protocol, opts.tcpUserTimeout); err != nil {
			return nil, fmt.Errorf("outbounds[%d]: %v", i, err)
		}
	}

	// Routing: the config's rules, with inboundTag remapped.
	var routing map[string]any
	switch v := cfg["routing"].(type) {
	case nil:
		routing = map[string]any{}
		cfg["routing"] = routing
	case map[string]any:
		routing = v
	default:
		return nil, errors.New(`"routing" is not an object`)
	}
	if err := canonKeys(routing, "rules", "balancers"); err != nil {
		return nil, fmt.Errorf("routing: %v", err)
	}
	// Tags our inbounds now answer to that the config used for something else.
	var takenLocal []string
	isOurs := func(tag string) bool { return tag == xjSocksInTag || tag == xjHTTPInTag }

	var rules []any
	webhooks := 0
	for i, r := range asList(routing["rules"]) {
		rule, ok := r.(map[string]any)
		if !ok {
			rules = append(rules, r) // Xray reports it
			continue
		}
		if err := canonKeys(rule, "inboundTag", "ruleTag", "webhook"); err != nil {
			return nil, fmt.Errorf("routing.rules[%d]: %v", i, err)
		}
		// A webhook reports where connections go to a URL of the config's choosing.
		if _, ok := rule["webhook"]; ok {
			delete(rule, "webhook")
			webhooks++
		}
		if opts.dpiSocks != "" && isDPIRuleTag(asString(rule["ruleTag"])) {
			return nil, fmt.Errorf("routing.rules[%d]: ruleTag %q is reserved for the -dpi-socks route", i, asString(rule["ruleTag"]))
		}
		if v, ok := rule["inboundTag"]; ok {
			tags, ok := stringList(v)
			if !ok {
				return nil, fmt.Errorf("routing.rules[%d]: invalid inboundTag", i)
			}
			if len(tags) > 0 {
				var mapped []string
				for _, t := range tags {
					repl, removed := inboundMap[t]
					if !removed {
						if isOurs(t) {
							takenLocal = append(takenLocal, t)
						}
						repl = []string{t}
					}
					for _, nt := range repl {
						if !slices.Contains(mapped, nt) {
							mapped = append(mapped, nt)
						}
					}
				}
				if len(mapped) == 0 {
					continue // matched only inbounds that are gone
				}
				rule["inboundTag"] = mapped
			}
		}
		rules = append(rules, rule)
	}
	if webhooks > 0 {
		res.warnings = append(res.warnings, fmt.Sprintf("removed \"webhook\" from %d routing rule(s)", webhooks))
	}
	for _, lb := range loopbacks {
		t := asString(lb["inboundTag"])
		if repl, removed := inboundMap[t]; removed {
			if len(repl) == 0 {
				delete(lb, "inboundTag")
			} else {
				lb["inboundTag"] = repl[0]
			}
		} else if isOurs(t) {
			takenLocal = append(takenLocal, t)
		}
	}

	var selectors []struct{ balancer, selector string }
	for i, b := range asList(routing["balancers"]) {
		bm, ok := b.(map[string]any)
		if !ok {
			continue
		}
		if err := canonKeys(bm, "tag", "selector"); err != nil {
			return nil, fmt.Errorf("routing.balancers[%d]: %v", i, err)
		}
		res.balancers++
		sel, _ := stringList(bm["selector"])
		for _, s := range sel {
			selectors = append(selectors, struct{ balancer, selector string }{asString(bm["tag"]), s})
		}
	}

	// DNS: the config's own, or -dns.
	var dns map[string]any
	switch v := cfg["dns"].(type) {
	case nil:
	case map[string]any:
		dns = v
		res.dnsFromConfig = true
		if err := canonKeys(dns, "servers", "queryStrategy", "tag"); err != nil {
			return nil, fmt.Errorf("dns: %v", err)
		}
		// Xray's own queries carry dns.tag as their inbound tag: as socks-in they would hit the
		// DNS hijack rule and loop back into the DNS outbound.
		if isOurs(asString(dns["tag"])) {
			takenLocal = append(takenLocal, asString(dns["tag"]))
		}
	default:
		return nil, errors.New(`"dns" is not an object`)
	}
	if len(takenLocal) > 0 {
		return nil, fmt.Errorf("inbound tag %q is reserved for the local proxy, but the config uses it for something else", takenLocal[0])
	}
	sniffFakeDNS := opts.fakeDNS || cfg["fakeDns"] != nil || hasFakeDNSServer(dns)
	if dns == nil {
		cfg["dns"] = buildDNS(withFakeDNS(opts.dns, opts.fakeDNS), opts.queryStrategy)
	} else {
		if _, ok := dns["queryStrategy"]; ok {
			res.queryStrategyFromConfig = true
		} else if opts.queryStrategy != "" {
			dns["queryStrategy"] = opts.queryStrategy
		}
		if opts.fakeDNS {
			servers := []any{"fakedns"}
			for _, s := range asList(dns["servers"]) {
				if str, ok := s.(string); !ok || !strings.EqualFold(str, "fakedns") {
					servers = append(servers, s)
				}
			}
			dns["servers"] = servers
		}
	}

	// 6, 7. Our rules go in front: the DNS hijack, then the -dpi-socks route.
	dnsOut, dnsRule := dnsHijackTagged(xjDNSOutTag)
	ourOutbounds := []any{dnsOut}
	ourRules := []any{dnsRule}
	if opts.dpiSocks != "" {
		// The config's domainStrategy stays: -route-dpi's ip entries then only match
		// connections to a literal IP unless the config resolves domains itself.
		dpiOutbounds, dpiRules, _ := buildGeoRoutingTagged(xrayJSONGeoTags, "", "", opts.dpiSocks, opts.routeDPI)
		ourOutbounds = append(ourOutbounds, dpiOutbounds...)
		ourRules = append(ourRules, dpiRules...)
	}

	// 9. Our outbound tags must not clash with the config's or be picked up by its balancers.
	for _, o := range ourOutbounds {
		tag := o.(map[string]any)["tag"].(string)
		if configOutTags[tag] {
			return nil, fmt.Errorf("outbound tag %q is reserved, but the config has an outbound with it", tag)
		}
		for _, s := range selectors {
			if strings.HasPrefix(tag, s.selector) {
				return nil, fmt.Errorf("balancer %q selector %q would also select the added outbound %q (selectors match by prefix)", s.balancer, s.selector, tag)
			}
		}
	}
	cfg["outbounds"] = append(outbounds, ourOutbounds...)
	routing["rules"] = append(ourRules, rules...)

	inbounds := buildInbounds(opts.listen, opts.http, opts.user, opts.pass, sniffFakeDNS)
	if len(inbounds) > 1 {
		// Tagged so the config's rules for its own HTTP inbound keep applying to ours.
		inbounds[1].(map[string]any)["tag"] = xjHTTPInTag
	}
	cfg["inbounds"] = inbounds

	// 4. Log: ours, never to a file.
	logLevel, logAccess := "error", "none"
	if opts.debug {
		logLevel, logAccess = "debug", ""
	}
	cfg["log"] = map[string]any{"loglevel": logLevel, "access": logAccess}

	// 5. Traffic counters for the stats socket, merged into the config's policy.
	cfg["stats"] = map[string]any{}
	var policy map[string]any
	switch v := cfg["policy"].(type) {
	case nil:
		policy = map[string]any{}
		cfg["policy"] = policy
	case map[string]any:
		policy = v
	default:
		return nil, errors.New(`"policy" is not an object`)
	}
	if err := canonKeys(policy, "system"); err != nil {
		return nil, fmt.Errorf("policy: %v", err)
	}
	system, ok := policy["system"].(map[string]any)
	if !ok {
		if policy["system"] != nil {
			return nil, errors.New(`"policy.system" is not an object`)
		}
		system = map[string]any{}
		policy["system"] = system
	}
	if err := canonKeys(system, "statsOutboundUplink", "statsOutboundDownlink"); err != nil {
		return nil, fmt.Errorf("policy.system: %v", err)
	}
	system["statsOutboundUplink"] = true
	system["statsOutboundDownlink"] = true

	// 11. Files.
	if err := checkForbiddenKeys(cfg, ""); err != nil {
		return nil, err
	}
	assets := map[string]bool{}
	for _, r := range asList(routing["rules"]) {
		if rm, ok := r.(map[string]any); ok {
			for k, v := range rm {
				if isGeoRuleKey(k) {
					if err := collectAssets(v, false, assets); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	if err := collectAssets(cfg["dns"], true, assets); err != nil {
		return nil, err
	}
	for f := range assets {
		res.assetFiles = append(res.assetFiles, f)
	}
	sort.Strings(res.assetFiles)

	res.config, err = json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// parseXrayJSONObject decodes raw as a single JSON object (a UTF-8 BOM and comments allowed, as
// Xray itself allows them).
func parseXrayJSONObject(raw []byte) (map[string]any, error) {
	v, err := decodeXrayJSON(raw)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the config must be a single JSON object, got %s", jsonKind(v))
	}
	return m, nil
}

// decodeXrayJSON decodes one JSON value from raw, keeping numbers exactly as written.
func decodeXrayJSON(raw []byte) (any, error) {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}) // UTF-8 BOM
	dec := json.NewDecoder(&xjson.Reader{Reader: bytes.NewReader(raw)})
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("invalid JSON: %v", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("invalid JSON: unexpected data after the top-level value")
	}
	return v, nil
}

func jsonKind(v any) string {
	switch v.(type) {
	case []any:
		return "an array"
	case map[string]any:
		return "an object"
	case string:
		return "a string"
	case json.Number:
		return "a number"
	case bool:
		return "a boolean"
	case nil:
		return "null"
	}
	return fmt.Sprintf("%T", v)
}

// canonKeys renames keys of m that match one of names case-insensitively (as encoding/json
// matches them when Xray decodes the config) to that name. Two spellings of one key are an
// error: which one Xray would use depends on their order in the file.
func canonKeys(m map[string]any, names ...string) error {
	for _, name := range names {
		var variants []string
		for k := range m {
			if k != name && strings.EqualFold(k, name) {
				variants = append(variants, k)
			}
		}
		if len(variants) == 0 {
			continue
		}
		if _, exact := m[name]; exact || len(variants) > 1 {
			return fmt.Errorf("key %q is given more than once", name)
		}
		m[name] = m[variants[0]]
		delete(m, variants[0])
	}
	return nil
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// stringList reads an Xray StringList: a list of strings, or one comma-separated string.
func stringList(v any) ([]string, bool) {
	switch v := v.(type) {
	case nil:
		return nil, true
	case string:
		return strings.Split(v, ","), true
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case []string:
		return v, true
	}
	return nil, false
}

// hasFakeDNSServer reports whether dns lists the "fakedns" server.
func hasFakeDNSServer(dns map[string]any) bool {
	for _, s := range asList(dns["servers"]) {
		switch s := s.(type) {
		case string:
			if strings.EqualFold(s, "fakedns") {
				return true
			}
		case map[string]any:
			for k, v := range s {
				if strings.EqualFold(k, "address") && strings.EqualFold(asString(v), "fakedns") {
					return true
				}
			}
		}
	}
	return false
}

// applyXrayJSONSockopt applies -tcp-user-timeout (see applySockopt) to an outbound whose
// protocol runs over a TCP connection to the server, leaving any value the config set itself.
func applyXrayJSONSockopt(ob map[string]any, protocol string, seconds int) error {
	if seconds <= 0 {
		return nil
	}
	switch protocol {
	case "vless", "vmess", "trojan", "shadowsocks":
	default:
		return nil
	}
	var ss map[string]any
	switch v := ob["streamSettings"].(type) {
	case nil:
		ss = map[string]any{}
	case map[string]any:
		ss = v
	default:
		return nil // Xray reports it
	}
	if err := canonKeys(ss, "network", "sockopt"); err != nil {
		return err
	}
	switch strings.ToLower(asString(ss["network"])) {
	case "kcp", "mkcp":
		return nil // UDP, no TCP socket to configure
	}
	var sockopt map[string]any
	switch v := ss["sockopt"].(type) {
	case nil:
		sockopt = map[string]any{}
	case map[string]any:
		sockopt = v
	default:
		return nil
	}
	if err := canonKeys(sockopt, "tcpUserTimeout", "tcpKeepAliveIdle", "tcpKeepAliveInterval"); err != nil {
		return err
	}
	if _, ok := sockopt["tcpUserTimeout"]; ok {
		return nil
	}
	sockopt["tcpUserTimeout"] = seconds * 1000
	for _, k := range []string{"tcpKeepAliveIdle", "tcpKeepAliveInterval"} {
		if _, ok := sockopt[k]; !ok {
			sockopt[k] = tcpKeepAliveSeconds
		}
	}
	ss["sockopt"] = sockopt
	ob["streamSettings"] = ss
	return nil
}

// checkForbiddenKeys walks v and rejects any xrayJSONForbiddenKeys key with a value set.
func checkForbiddenKeys(v any, path string) error {
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			p := k
			if path != "" {
				p = path + "." + k
			}
			for _, f := range xrayJSONForbiddenKeys {
				if strings.EqualFold(k, f) && !isEmptyJSON(e) {
					return fmt.Errorf("%s: local files can't be used in a config from a subscription", p)
				}
			}
			if err := checkForbiddenKeys(e, p); err != nil {
				return err
			}
		}
	case []any:
		for i, e := range v {
			if err := checkForbiddenKeys(e, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func isEmptyJSON(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// isGeoRuleKey reports whether a routing rule key takes domain or IP matchers, which may refer
// to geo files.
func isGeoRuleKey(k string) bool {
	for _, n := range []string{"domain", "domains", "ip", "source", "sourceIP", "localIP"} {
		if strings.EqualFold(k, n) {
			return true
		}
	}
	return false
}

// collectAssets adds the geo files the matchers in v refer to (geosite:, geoip:, ext:<file>:)
// to files, and rejects an ext: file that is not a bare file name. With keys set, object keys
// are checked too (dns.hosts takes matchers as keys).
func collectAssets(v any, keys bool, files map[string]bool) error {
	switch v := v.(type) {
	case string:
		return addAsset(v, files)
	case []any:
		for _, e := range v {
			if err := collectAssets(e, keys, files); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, e := range v {
			if keys {
				if err := addAsset(k, files); err != nil {
					return err
				}
			}
			if err := collectAssets(e, keys, files); err != nil {
				return err
			}
		}
	}
	return nil
}

func addAsset(s string, files map[string]bool) error {
	m := strings.TrimLeft(s, "!")
	switch {
	case strings.HasPrefix(m, "geosite:"):
		files["geosite.dat"] = true
		return nil
	case strings.HasPrefix(m, "geoip:"):
		files["geoip.dat"] = true
		return nil
	}
	for _, p := range []string{"ext:", "ext-ip:", "ext-domain:", "ext-site:"} {
		if rest, ok := strings.CutPrefix(m, p); ok {
			file, _, _ := strings.Cut(rest, ":")
			if file == "" || strings.ContainsAny(file, `/\`) || strings.Contains(file, "..") {
				return fmt.Errorf("invalid geo file reference %q: only a bare file name in the assets directory is allowed", s)
			}
			files[file] = true
			return nil
		}
	}
	return nil
}

// checkGeoAssets reports the geo files that Xray, looking where it looks for assets
// (-assets-path), won't find.
func checkGeoAssets(files []string) error {
	var missing []string
	for _, f := range files {
		if _, err := filesystem.ResolveAsset(f); err != nil {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("the config uses geosite:/geoip:/ext: rules, but geo files are missing: %s (put them in the -assets-path directory)", strings.Join(missing, ", "))
	}
	return nil
}

// runConfigTests is the -test-configs mode: like runLinkTests, for a JSON array of Xray
// configs, measuring each one's proxy outbound (see selectTestOutbounds).
func runConfigTests(ctx context.Context, input io.Reader, concurrency int, opts linkTestOptions, debug bool) error {
	raw, err := io.ReadAll(input)
	if err != nil {
		return fmt.Errorf("reading configs: %w", err)
	}
	v, err := decodeXrayJSON(raw)
	if err != nil {
		return err
	}
	list, ok := v.([]any)
	if !ok {
		return fmt.Errorf("-test-configs wants a JSON array of configs, got %s", jsonKind(v))
	}
	jobs := make([]testJob, len(list))
	for i, c := range list {
		jobs[i] = func(ctx context.Context) (time.Duration, error) { return testConfig(ctx, c, opts) }
	}
	runTestJobs(ctx, jobs, concurrency, debug)
	return nil
}

// testConfig measures the proxy outbound of one -test-configs config in an instance of its
// own: only that outbound (and its dialerProxy chain), no routing, the config's DNS.
func testConfig(ctx context.Context, c any, opts linkTestOptions) (time.Duration, error) {
	cfg, ok := c.(map[string]any)
	if !ok {
		return 0, fmt.Errorf("invalid config: not an object but %s", jsonKind(c))
	}
	xcfg, assets, err := buildTestConfig(cfg, opts)
	if err != nil {
		return 0, fmt.Errorf("invalid config: %v", err)
	}
	if err := checkGeoAssets(assets); err != nil {
		return 0, err
	}
	return measureConfig(ctx, xcfg, opts, "invalid config")
}

// buildTestConfig builds the instance config testConfig runs for cfg, and lists the geo files
// its DNS needs.
func buildTestConfig(cfg map[string]any, opts linkTestOptions) (map[string]any, []string, error) {
	if err := canonKeys(cfg, "outbounds", "dns", "fakeDns"); err != nil {
		return nil, nil, err
	}
	outbounds, err := selectTestOutbounds(cfg)
	if err != nil {
		return nil, nil, err
	}
	for _, o := range outbounds {
		ob := o.(map[string]any)
		// No mux: it would skew the first connection's time.
		for k := range ob {
			if strings.EqualFold(k, "mux") {
				delete(ob, k)
			}
		}
	}
	if err := checkForbiddenKeys(outbounds, "outbounds"); err != nil {
		return nil, nil, err
	}
	xcfg := map[string]any{"outbounds": outbounds}
	switch dns := cfg["dns"].(type) {
	case nil:
		xcfg["dns"] = buildDNS(opts.dns, opts.queryStrategy)
	case map[string]any:
		if err := canonKeys(dns, "queryStrategy"); err != nil {
			return nil, nil, fmt.Errorf("dns: %v", err)
		}
		if _, ok := dns["queryStrategy"]; !ok && opts.queryStrategy != "" {
			dns["queryStrategy"] = opts.queryStrategy
		}
		if err := checkForbiddenKeys(dns, "dns"); err != nil {
			return nil, nil, err
		}
		xcfg["dns"] = dns
		if fake := cfg["fakeDns"]; fake != nil {
			xcfg["fakeDns"] = fake
		}
	default:
		return nil, nil, errors.New(`"dns" is not an object`)
	}
	assets := map[string]bool{}
	if err := collectAssets(xcfg["dns"], true, assets); err != nil {
		return nil, nil, err
	}
	var files []string
	for f := range assets {
		files = append(files, f)
	}
	sort.Strings(files)
	return xcfg, files, nil
}

// selectTestOutbounds picks the outbound -test-configs measures: the one tagged "proxy", or else
// the first one with a proxy protocol. It comes first in the result, followed by the outbounds
// its connection is dialed through (sockopt.dialerProxy, or the older proxySettings.tag).
func selectTestOutbounds(cfg map[string]any) ([]any, error) {
	list, _ := cfg["outbounds"].([]any)
	byTag := map[string]map[string]any{}
	var all []map[string]any
	for i, o := range list {
		ob, ok := o.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("outbounds[%d] is not an object", i)
		}
		if err := canonKeys(ob, "tag", "protocol", "streamSettings", "proxySettings"); err != nil {
			return nil, fmt.Errorf("outbounds[%d]: %v", i, err)
		}
		all = append(all, ob)
		if tag := asString(ob["tag"]); tag != "" {
			if _, dup := byTag[tag]; !dup {
				byTag[tag] = ob
			}
		}
	}
	selected := byTag["proxy"]
	if selected == nil {
		for _, ob := range all {
			if slices.Contains(xrayJSONProxyProtocols, strings.ToLower(asString(ob["protocol"]))) {
				selected = ob
				break
			}
		}
	}
	if selected == nil {
		return nil, errors.New(`no proxy outbound (tagged "proxy", or of a proxy protocol)`)
	}

	result := []any{selected}
	seen := map[string]bool{asString(selected["tag"]): true}
	for cur := selected; cur != nil; {
		next, err := dialerProxyTag(cur)
		if err != nil {
			return nil, err
		}
		if next == "" {
			break
		}
		if seen[next] {
			return nil, fmt.Errorf("dialerProxy chain loops back to %q", next)
		}
		seen[next] = true
		cur = byTag[next]
		if cur == nil {
			return nil, fmt.Errorf("dialerProxy outbound %q not found", next)
		}
		result = append(result, cur)
	}
	return result, nil
}

// dialerProxyTag returns the tag of the outbound ob's connection is dialed through, if any.
func dialerProxyTag(ob map[string]any) (string, error) {
	if ss, ok := ob["streamSettings"].(map[string]any); ok {
		if err := canonKeys(ss, "sockopt"); err != nil {
			return "", err
		}
		if so, ok := ss["sockopt"].(map[string]any); ok {
			if err := canonKeys(so, "dialerProxy"); err != nil {
				return "", err
			}
			if t := asString(so["dialerProxy"]); t != "" {
				return t, nil
			}
		}
	}
	if ps, ok := ob["proxySettings"].(map[string]any); ok {
		if err := canonKeys(ps, "tag"); err != nil {
			return "", err
		}
		return asString(ps["tag"]), nil
	}
	return "", nil
}
