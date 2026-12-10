package xrayconf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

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
// canonical spelling by CanonKeys.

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

// XrayJSONProxyProtocols are the outbound protocols that carry traffic to a server: the stats
// socket counts their traffic, and -test-configs measures one of them.
var XrayJSONProxyProtocols = []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria", "wireguard", "socks", "http"}

// xrayJSONLocalInbounds are the inbound protocols whose tags in the config's rules now mean our
// SOCKS5/HTTP inbounds.
var xrayJSONLocalInbounds = []string{"socks", "http", "mixed", "tun"}

// XrayJSONOptions are the flags that shape a -xray-json config.
type XrayJSONOptions struct {
	Listen, HTTP, User, Pass string
	FakeDNS                  bool
	Debug                    bool
	DNS                      []string // used only if the config has no "dns" section
	QueryStrategy            string   // used only if the config's dns has no queryStrategy
	DPISocks, RouteDPI       string   // -dpi-socks (empty = off) and the resolved -route-dpi
	TCPUserTimeout           int      // seconds, 0 = off
}

// XrayJSONResult is a prepared -xray-json config and what main needs to know about it.
type XrayJSONResult struct {
	Config     []byte
	ProxyTags  []string // outbounds whose traffic the stats socket counts
	DefaultTag string   // tag of the first outbound, which Xray uses by default
	Outbounds  int      // number of the config's own outbounds
	Balancers  int
	Warnings   []string // what was removed, by name only

	DNSFromConfig           bool // the config has a "dns" section, so -dns was not used
	QueryStrategyFromConfig bool // its dns sets queryStrategy, so -dns-query-strategy was not used
}

// PrepareXrayJSONConfig turns raw, one Xray client config as JSON, into the config to run: its
// inbounds replaced by ours, service sections removed or replaced, and the DNS hijack (plus the
// -dpi-socks route) added in front of its rules. It has no side effects.
func PrepareXrayJSONConfig(raw []byte, opts XrayJSONOptions) (*XrayJSONResult, error) {
	cfg, err := parseXrayJSONObject(raw)
	if err != nil {
		return nil, err
	}
	res := &XrayJSONResult{}

	// Top level: keep the known sections, drop the dangerous ones and anything unknown (e.g.
	// Remnawave's "remarks").
	if err := CanonKeys(cfg, append(slices.Clone(xrayJSONSections), xrayJSONStripped...)...); err != nil {
		return nil, err
	}
	// Tags of inbounds that no longer exist, mapped to what replaces them in the rules (nil:
	// nothing, the tag is dropped).
	inboundMap := map[string][]string{}
	localTags := []string{xjSocksInTag}
	if opts.HTTP != "" {
		localTags = append(localTags, xjHTTPInTag)
	}
	if rev, ok := cfg["reverse"].(map[string]any); ok {
		// Reverse bridges act as inbounds: rules match their traffic by inboundTag.
		if err := CanonKeys(rev, "bridges"); err != nil {
			return nil, fmt.Errorf("reverse: %v", err)
		}
		for _, b := range AsList(rev["bridges"]) {
			if bm, ok := b.(map[string]any); ok {
				if err := CanonKeys(bm, "tag"); err != nil {
					return nil, fmt.Errorf("reverse: %v", err)
				}
				if tag := AsString(bm["tag"]); tag != "" {
					inboundMap[tag] = nil
				}
			}
		}
	}
	for _, name := range xrayJSONStripped {
		if _, ok := cfg[name]; ok {
			delete(cfg, name)
			res.Warnings = append(res.Warnings, fmt.Sprintf("removed the %q section", name))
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
			if err := CanonKeys(im, "tag", "protocol"); err != nil {
				return nil, fmt.Errorf("inbounds[%d]: %v", i, err)
			}
			tag := AsString(im["tag"])
			if tag == "" {
				continue
			}
			if slices.Contains(xrayJSONLocalInbounds, strings.ToLower(AsString(im["protocol"]))) {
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
	res.Outbounds = len(outbounds)
	configOutTags := map[string]bool{}
	var loopbacks []map[string]any
	for i, o := range outbounds {
		ob, ok := o.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("outbounds[%d] is not an object", i)
		}
		if err := CanonKeys(ob, "tag", "protocol", "settings", "streamSettings"); err != nil {
			return nil, fmt.Errorf("outbounds[%d]: %v", i, err)
		}
		tag := AsString(ob["tag"])
		protocol := strings.ToLower(AsString(ob["protocol"]))
		if i == 0 {
			res.DefaultTag = tag
		}
		if tag != "" {
			configOutTags[tag] = true
			if slices.Contains(XrayJSONProxyProtocols, protocol) {
				res.ProxyTags = append(res.ProxyTags, tag)
			}
		}
		settings, _ := ob["settings"].(map[string]any)
		switch protocol {
		case "vless":
			// A VLESS reverse lets the server open connections into the device, which are
			// then routed like local traffic (to "direct", for example).
			if settings != nil {
				if err := CanonKeys(settings, "reverse"); err != nil {
					return nil, fmt.Errorf("outbounds[%d]: %v", i, err)
				}
				if rev, ok := settings["reverse"]; ok {
					if rm, ok := rev.(map[string]any); ok {
						if err := CanonKeys(rm, "tag"); err != nil {
							return nil, fmt.Errorf("outbounds[%d]: %v", i, err)
						}
						if rtag := AsString(rm["tag"]); rtag != "" {
							if _, seen := inboundMap[rtag]; !seen {
								inboundMap[rtag] = nil
							}
						}
					}
					delete(settings, "reverse")
					res.Warnings = append(res.Warnings, fmt.Sprintf("removed \"reverse\" from outbound %q", tag))
				}
			}
		case "loopback":
			if settings != nil {
				if err := CanonKeys(settings, "inboundTag"); err != nil {
					return nil, fmt.Errorf("outbounds[%d]: %v", i, err)
				}
				loopbacks = append(loopbacks, settings)
			}
		}
		// 10. -tcp-user-timeout, for protocols whose server connection is TCP dialed from here.
		if err := applyXrayJSONSockopt(ob, protocol, opts.TCPUserTimeout); err != nil {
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
	if err := CanonKeys(routing, "rules", "balancers"); err != nil {
		return nil, fmt.Errorf("routing: %v", err)
	}
	// Tags our inbounds now answer to that the config used for something else.
	var takenLocal []string
	isOurs := func(tag string) bool { return tag == xjSocksInTag || tag == xjHTTPInTag }

	var rules []any
	webhooks := 0
	for i, r := range AsList(routing["rules"]) {
		rule, ok := r.(map[string]any)
		if !ok {
			rules = append(rules, r) // Xray reports it
			continue
		}
		if err := CanonKeys(rule, "inboundTag", "ruleTag", "webhook"); err != nil {
			return nil, fmt.Errorf("routing.rules[%d]: %v", i, err)
		}
		// A webhook reports where connections go to a URL of the config's choosing.
		if _, ok := rule["webhook"]; ok {
			delete(rule, "webhook")
			webhooks++
		}
		if opts.DPISocks != "" && isDPIRuleTag(AsString(rule["ruleTag"])) {
			return nil, fmt.Errorf("routing.rules[%d]: ruleTag %q is reserved for the -dpi-socks route", i, AsString(rule["ruleTag"]))
		}
		if v, ok := rule["inboundTag"]; ok {
			tags, ok := StringList(v)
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
		res.Warnings = append(res.Warnings, fmt.Sprintf("removed \"webhook\" from %d routing rule(s)", webhooks))
	}
	for _, lb := range loopbacks {
		t := AsString(lb["inboundTag"])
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
	for i, b := range AsList(routing["balancers"]) {
		bm, ok := b.(map[string]any)
		if !ok {
			continue
		}
		if err := CanonKeys(bm, "tag", "selector"); err != nil {
			return nil, fmt.Errorf("routing.balancers[%d]: %v", i, err)
		}
		res.Balancers++
		sel, _ := StringList(bm["selector"])
		for _, s := range sel {
			selectors = append(selectors, struct{ balancer, selector string }{AsString(bm["tag"]), s})
		}
	}

	// DNS: the config's own, or -dns.
	var dns map[string]any
	switch v := cfg["dns"].(type) {
	case nil:
	case map[string]any:
		dns = v
		res.DNSFromConfig = true
		if err := CanonKeys(dns, "servers", "queryStrategy", "tag"); err != nil {
			return nil, fmt.Errorf("dns: %v", err)
		}
		// Xray's own queries carry dns.tag as their inbound tag: as socks-in they would hit the
		// DNS hijack rule and loop back into the DNS outbound.
		if isOurs(AsString(dns["tag"])) {
			takenLocal = append(takenLocal, AsString(dns["tag"]))
		}
	default:
		return nil, errors.New(`"dns" is not an object`)
	}
	if len(takenLocal) > 0 {
		return nil, fmt.Errorf("inbound tag %q is reserved for the local proxy, but the config uses it for something else", takenLocal[0])
	}
	sniffFakeDNS := opts.FakeDNS || cfg["fakeDns"] != nil || hasFakeDNSServer(dns)
	if dns == nil {
		cfg["dns"] = BuildDNS(withFakeDNS(opts.DNS, opts.FakeDNS), opts.QueryStrategy)
	} else {
		if _, ok := dns["queryStrategy"]; ok {
			res.QueryStrategyFromConfig = true
		} else if opts.QueryStrategy != "" {
			dns["queryStrategy"] = opts.QueryStrategy
		}
		if opts.FakeDNS {
			servers := []any{"fakedns"}
			for _, s := range AsList(dns["servers"]) {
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
	if opts.DPISocks != "" {
		// The config's domainStrategy stays: -route-dpi's ip entries then only match
		// connections to a literal IP unless the config resolves domains itself.
		dpiOutbounds, dpiRules, _ := buildGeoRoutingTagged(xrayJSONGeoTags, "", "", opts.DPISocks, opts.RouteDPI)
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

	inbounds := buildInbounds(opts.Listen, opts.HTTP, opts.User, opts.Pass, sniffFakeDNS)
	if len(inbounds) > 1 {
		// Tagged so the config's rules for its own HTTP inbound keep applying to ours.
		inbounds[1].(map[string]any)["tag"] = xjHTTPInTag
	}
	cfg["inbounds"] = inbounds

	// 4. Log: ours, never to a file.
	logLevel, logAccess := "error", "none"
	if opts.Debug {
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
	if err := CanonKeys(policy, "system"); err != nil {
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
	if err := CanonKeys(system, "statsOutboundUplink", "statsOutboundDownlink"); err != nil {
		return nil, fmt.Errorf("policy.system: %v", err)
	}
	system["statsOutboundUplink"] = true
	system["statsOutboundDownlink"] = true

	// 11. Files. Which geo files exist and have which categories is up to geofilter.Filter, run on
	// every config before it's loaded; here only ext: file names are checked.
	if err := CheckForbiddenKeys(cfg, ""); err != nil {
		return nil, err
	}
	assets := map[string]bool{}
	for _, r := range AsList(routing["rules"]) {
		if rm, ok := r.(map[string]any); ok {
			for k, v := range rm {
				if isGeoRuleKey(k) {
					if err := CollectAssets(v, false, assets); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	if err := CollectAssets(cfg["dns"], true, assets); err != nil {
		return nil, err
	}

	res.Config, err = json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// parseXrayJSONObject decodes raw as a single JSON object (a UTF-8 BOM and comments allowed, as
// Xray itself allows them).
func parseXrayJSONObject(raw []byte) (map[string]any, error) {
	v, err := DecodeXrayJSON(raw)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the config must be a single JSON object, got %s", JSONKind(v))
	}
	return m, nil
}

// DecodeXrayJSON decodes one JSON value from raw, keeping numbers exactly as written.
func DecodeXrayJSON(raw []byte) (any, error) {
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

func JSONKind(v any) string {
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

// CanonKeys renames keys of m that match one of names case-insensitively (as encoding/json
// matches them when Xray decodes the config) to that name. Two spellings of one key are an
// error: which one Xray would use depends on their order in the file.
func CanonKeys(m map[string]any, names ...string) error {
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

func AsString(v any) string {
	s, _ := v.(string)
	return s
}

func AsList(v any) []any {
	l, _ := v.([]any)
	return l
}

// StringList reads an Xray StringList: a list of strings, or one comma-separated string.
func StringList(v any) ([]string, bool) {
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
	for _, s := range AsList(dns["servers"]) {
		switch s := s.(type) {
		case string:
			if strings.EqualFold(s, "fakedns") {
				return true
			}
		case map[string]any:
			for k, v := range s {
				if strings.EqualFold(k, "address") && strings.EqualFold(AsString(v), "fakedns") {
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
	if err := CanonKeys(ss, "network", "sockopt"); err != nil {
		return err
	}
	switch strings.ToLower(AsString(ss["network"])) {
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
	if err := CanonKeys(sockopt, "tcpUserTimeout", "tcpKeepAliveIdle", "tcpKeepAliveInterval"); err != nil {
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

// CheckForbiddenKeys walks v and rejects any xrayJSONForbiddenKeys key with a value set.
func CheckForbiddenKeys(v any, path string) error {
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			p := k
			if path != "" {
				p = path + "." + k
			}
			for _, f := range xrayJSONForbiddenKeys {
				if strings.EqualFold(k, f) && !IsEmptyJSON(e) {
					return fmt.Errorf("%s: local files can't be used in a config from a subscription", p)
				}
			}
			if err := CheckForbiddenKeys(e, p); err != nil {
				return err
			}
		}
	case []any:
		for i, e := range v {
			if err := CheckForbiddenKeys(e, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func IsEmptyJSON(v any) bool {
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

// CollectAssets adds the geo files the matchers in v refer to (geosite:, geoip:, ext:<file>:)
// to files, and rejects an ext: file that is not a bare file name. With keys set, object keys
// are checked too (dns.hosts takes matchers as keys).
func CollectAssets(v any, keys bool, files map[string]bool) error {
	switch v := v.(type) {
	case string:
		return addAsset(v, files)
	case []any:
		for _, e := range v {
			if err := CollectAssets(e, keys, files); err != nil {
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
			if err := CollectAssets(e, keys, files); err != nil {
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
